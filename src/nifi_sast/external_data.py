"""Where the data received from other systems goes in a flow (see ADR 0014)."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Callable, Iterator, Sequence, Set
from dataclasses import dataclass, replace

import re2

from nifi_sast._regex import matches_name
from nifi_sast.expression_language import (
    AttributeUse,
    Text,
    attribute_uses,
    attributes_with_fixed_values,
)
from nifi_sast.graph import FlowGraph
from nifi_sast.knowledge import ContentWriterCase, Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.source import JsonPath
from nifi_sast.urls import UNKNOWN, up_to_server


@dataclass(frozen=True)
class Content:
    """The content of the FlowFile is external."""


@dataclass(frozen=True)
class Attribute:
    """The value of an attribute is external."""

    name: str
    after_server: bool = False
    """The value is a URL, or the start of one, and only what follows its server is external."""


@dataclass(frozen=True)
class AttributesMatching:
    """The attributes whose name matches a pattern, except those overwritten or checked later."""

    pattern: str
    overwritten: frozenset[str] = frozenset()

    def includes(self, name: str) -> bool:
        return name not in self.overwritten and matches_name(self.pattern, name)


type ExternalData = Content | Attribute | AttributesMatching


@dataclass(frozen=True)
class TraceStep:
    """A Processor that receives external data, or writes it to an attribute or the content."""

    processor: Component
    data: ExternalData
    property_name: str | None = None
    """Property whose value is written, or ``None`` where the data is received."""


@dataclass(frozen=True)
class Trace:
    """External data and the steps it has taken, from the Processor that received it."""

    data: ExternalData
    steps: tuple[TraceStep, ...]

    def then(self, step: TraceStep) -> Trace:
        return Trace(step.data, (*self.steps, step))


class ExternalDataFlow:
    """External data that can arrive at each Processor.

    Each piece of data is followed on its own from Processor to Processor, by the shortest way
    first. Data that is already known to arrive at a Processor is not followed again, so loops end.
    """

    def __init__(self, flow: Flow, knowledge: Knowledge) -> None:
        self._flow = flow
        self._knowledge = knowledge
        self._graph = FlowGraph(flow)
        self._arriving: defaultdict[JsonPath, dict[ExternalData, Trace]] = defaultdict(dict)
        self._propagate()

    def arriving_at(self, processor: Component) -> list[Trace]:
        return list(self._arriving[processor.path].values())

    def attributes_in(self, processor: Component, value: Text) -> dict[str, Trace]:
        """External attributes in a value of a Processor, each with the way it got there."""
        return self._attributes_in(processor, value, carries)

    def attributes_in_server(self, processor: Component, url: Text) -> dict[str, Trace]:
        """External attributes that can change the server of a URL."""
        return self._attributes_in(processor, up_to_server(url), changes_server)

    def _attributes_in(
        self,
        processor: Component,
        value: Text,
        matches: Callable[[AttributeUse, ExternalData, Knowledge], bool],
    ) -> dict[str, Trace]:
        found: dict[str, Trace] = {}
        traces = self.arriving_at(processor)
        for use in attribute_uses(value):
            trace = next((t for t in traces if matches(use, t.data, self._knowledge)), None)
            if trace is not None:
                found.setdefault(", ".join(use.names or use.patterns) or "?", trace)
        return found

    def _propagate(self) -> None:
        pending: deque[tuple[Component, Trace]] = deque()
        for source in self._flow.processors:
            for data in self._received_by(source):
                trace = Trace(data, (TraceStep(source, data),))
                pending.extend((r.destination, trace) for r in self._graph.routes_from(source))
        while pending:
            processor, arrival = pending.popleft()
            added = self._add(processor, arrival)
            if added is not None:
                pending.extend(self._following(processor, added))

    def _following(self, processor: Component, trace: Trace) -> Iterator[tuple[Component, Trace]]:
        """The next Processors, with the external data that arrives at them."""
        for route in self._graph.routes_from(processor):
            for relationship in route.relationships:
                for leaving in self._leaving(processor, relationship, trace):
                    yield route.destination, leaving

    def _add(self, processor: Component, arrival: Trace) -> Trace | None:
        """Record what arrives at a Processor, or return ``None`` if it was already known.

        An attribute is external if it is not overwritten in some of the ways to arrive. Keeping
        only the names overwritten in all of them avoids following every combination of branches.
        """
        arrived = self._arriving[processor.path]
        data = arrival.data
        if not isinstance(data, AttributesMatching):
            return None if data in arrived else arrived.setdefault(data, arrival)
        key = AttributesMatching(data.pattern)
        known = arrived.get(key)
        if known is not None and isinstance(known.data, AttributesMatching):
            overwritten = known.data.overwritten & data.overwritten
            if overwritten == known.data.overwritten:
                return None
            arrival = replace(known, data=replace(key, overwritten=overwritten))
        arrived[key] = arrival
        return arrival

    def _received_by(self, processor: Component) -> Iterator[ExternalData]:
        source = self._knowledge.external_sources.get(processor.type)
        if source is None:
            return
        yield Content()
        for pattern in source.attributes:
            yield AttributesMatching(pattern)
        names = self._text(processor, source.name_pattern_property)
        if names:
            prefix = self._text(processor, source.name_prefix_property)
            yield AttributesMatching(f"{re.escape(prefix)}(?:{names})")

    def _leaving(self, processor: Component, relationship: str, trace: Trace) -> Iterator[Trace]:
        """The external data in the FlowFiles that leave by ``relationship``."""
        attributes: Sequence[str] = ()
        if relationship in self._knowledge.attribute_writers.get(processor.type, ()):
            attributes = processor.dynamic_properties
        content = self._content_writer(processor, relationship)

        for name in attributes:
            if self._uses(processor, name, trace.data):
                in_server = self._changes_server(processor, name, trace.data)
                attribute = Attribute(name, after_server=not in_server)
                yield trace.then(TraceStep(processor, attribute, name))
        if content is not None:
            for name in self._written_to_content(processor, content, trace.data):
                yield trace.then(TraceStep(processor, Content(), name))
        if isinstance(trace.data, Content) and self._extracts(processor, relationship):
            for name in processor.dynamic_properties:
                yield trace.then(TraceStep(processor, Attribute(name), name))
                # ExtractText adds an attribute for each group, such as ``name.1``.
                groups = AttributesMatching(rf"{re.escape(name)}\..*")
                yield trace.then(TraceStep(processor, groups, name))

        new_content = relationship in self._knowledge.new_content.get(processor.type, ())
        replaced = new_content or (content is not None and content.replaces)
        # A value that has been compared with fixed ones is as safe as one overwritten with them.
        safe = {*attributes, *self._checked(processor, relationship)}
        kept = _kept(trace.data, safe, content_replaced=replaced)
        if kept is not None:
            yield replace(trace, data=kept)

    def _checked(self, processor: Component, relationship: str) -> frozenset[str]:
        """Attributes that can only have fixed values in the FlowFiles of ``relationship``."""
        router = self._knowledge.attribute_routers.get(processor.type)
        if router is None or relationship == router.unmatched:
            return frozenset()
        strategy = router.strategies.get(self._text(processor, router.strategy_property))
        conditions: Sequence[str] = ()
        if strategy == "property":
            conditions = [relationship]
        elif strategy is not None and relationship == router.matched:
            conditions = processor.dynamic_properties
        checked = [
            attributes_with_fixed_values(self._flow.expressions(processor, name))
            for name in conditions
        ]
        if not checked:
            return frozenset()
        if strategy == "any":
            return frozenset.intersection(*checked)
        return frozenset.union(*checked)

    def _uses(self, processor: Component, property_name: str, data: ExternalData) -> bool:
        """Whether an attribute in ``data`` can be part of the value of a property."""
        uses = self._flow.attribute_uses(processor, property_name)
        return any(carries(use, data, self._knowledge) for use in uses)

    def _changes_server(self, processor: Component, property_name: str, data: ExternalData) -> bool:
        """Whether ``data`` can change the server if the value of a property is used as a URL."""
        url = self._flow.expressions(processor, property_name, unknown_parameter=UNKNOWN)
        uses = attribute_uses(up_to_server(url))
        return any(changes_server(use, data, self._knowledge) for use in uses)

    def _written_to_content(
        self, processor: Component, writer: ContentWriterCase, data: ExternalData
    ) -> Iterator[str]:
        """The properties by which ``data`` can become part of the content."""
        for name in writer.properties:
            if isinstance(data, Content):
                reference = writer.content_reference
                found = reference and re2.search(reference, self._text(processor, name))
            else:
                found = self._uses(processor, name, data)
            if found:
                yield name

    def _content_writer(self, processor: Component, relationship: str) -> ContentWriterCase | None:
        writer = self._knowledge.content_writers.get(processor.type)
        if writer is None or relationship != writer.relationship:
            return None
        return next(
            (
                case
                for case in writer.cases
                if all(self._text(processor, name) in values for name, values in case.when.items())
            ),
            None,
        )

    def _extracts(self, processor: Component, relationship: str) -> bool:
        extractor = self._knowledge.attribute_extractors.get(processor.type)
        return (
            extractor is not None
            and relationship == extractor.relationship
            and all(
                self._text(processor, name) == value for name, value in extractor.requires.items()
            )
        )

    def _text(self, processor: Component, property_name: str | None) -> str:
        """Value of a property, or an empty text if it is not set or not known."""
        value = self._flow.resolve(processor, property_name) if property_name else None
        return (value and value.text) or ""


def _kept(data: ExternalData, safe: Set[str], *, content_replaced: bool) -> ExternalData | None:
    """What is left of ``data`` after some attributes become safe, or the content is replaced."""
    match data:
        case Content():
            return None if content_replaced else data
        case Attribute(name):
            return None if name in safe else data
        case AttributesMatching():
            names = data.overwritten.union(filter(data.includes, safe))
            return replace(data, overwritten=names)


def carries(use: AttributeUse, data: ExternalData, knowledge: Knowledge) -> bool:
    """Whether ``data`` can be part of the result of an expression because of ``use``."""
    for step in use.steps:
        name = step.function.name
        if name in knowledge.non_text_functions:
            return False
        if name == "ifElse" and step.argument is None:
            return False  # The value only decides which argument is the result.
    match data:
        case Content():
            return False
        case Attribute(name):
            return use.may_read(name)
        case AttributesMatching():
            # Whether two patterns can match the same name is not calculated: they are assumed to.
            return not use.names or any(data.includes(name) for name in use.names)


def changes_server(use: AttributeUse, data: ExternalData, knowledge: Knowledge) -> bool:
    """Whether ``data`` can change the server of a URL because of ``use``, which is before its end.

    A function can take only a part of the attribute, so then all of it is considered external.
    """
    after_server = isinstance(data, Attribute) and data.after_server and not use.steps
    return not after_server and carries(use, data, knowledge)
