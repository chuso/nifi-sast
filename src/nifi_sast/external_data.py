"""Where the data received from other systems goes in a flow (see ADR 0014)."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace

from nifi_sast._regex import matches_name
from nifi_sast.expression_language import AttributeUse
from nifi_sast.graph import FlowGraph
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.source import JsonPath


@dataclass(frozen=True)
class Content:
    """The content of the FlowFile is external."""


@dataclass(frozen=True)
class Attribute:
    """The value of an attribute is external."""

    name: str


@dataclass(frozen=True)
class AttributesMatching:
    """The attributes whose name matches a pattern, except those overwritten later."""

    pattern: str
    overwritten: frozenset[str] = frozenset()

    def includes(self, name: str) -> bool:
        return name not in self.overwritten and matches_name(self.pattern, name)


type ExternalData = Content | Attribute | AttributesMatching


@dataclass(frozen=True)
class TraceStep:
    """A Processor that receives external data, or writes it to an attribute."""

    processor: Component
    data: ExternalData
    property_name: str | None = None
    """Property that writes the attribute, or ``None`` where the data is received."""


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
        written: Sequence[str] = ()
        if relationship in self._knowledge.attribute_writers.get(processor.type, ()):
            written = processor.dynamic_properties
        for name in written:
            uses = self._flow.attribute_uses(processor, name)
            if any(carries(use, trace.data, self._knowledge) for use in uses):
                yield trace.then(TraceStep(processor, Attribute(name), name))
        match trace.data:
            case Content():
                if self._extracts(processor, relationship):
                    for name in processor.dynamic_properties:
                        yield trace.then(TraceStep(processor, Attribute(name), name))
                        # ExtractText adds an attribute for each group, such as ``name.1``.
                        groups = AttributesMatching(rf"{re.escape(name)}\..*")
                        yield trace.then(TraceStep(processor, groups, name))
                if relationship not in self._knowledge.new_content.get(processor.type, ()):
                    yield trace
            case Attribute(name):
                if name not in written:
                    yield trace
            case AttributesMatching() as data:
                overwritten = data.overwritten.union(filter(data.includes, written))
                yield replace(trace, data=replace(data, overwritten=overwritten))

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
