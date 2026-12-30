"""Flow model: what a flow contains and how it is connected, independent of the file format."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cached_property
from typing import Any

from nifi_sast.expression_language import (
    AttributeUse,
    Text,
    attribute_uses,
    parse,
    split_expressions,
)
from nifi_sast.source import FlowFile, JsonPath


class ComponentKind(StrEnum):
    PROCESSOR = "processors"
    CONTROLLER_SERVICE = "controllerServices"


class PortKind(StrEnum):
    INPUT = "inputPorts"
    OUTPUT = "outputPorts"


type RenamedProperties = Mapping[str, Mapping[str, Sequence[str]]]
"""For each component type, the current name of its renamed properties and the previous ones."""


@dataclass(frozen=True)
class Parameter:
    name: str
    value: str | None
    sensitive: bool
    context: str
    """Name of the Parameter Context that defines it."""
    path: JsonPath

    @property
    def container(self) -> tuple[str, ...]:
        return (self.context,)


@dataclass(frozen=True)
class ParameterContext:
    name: str
    parameters: Mapping[str, Parameter]
    inherited: tuple[str, ...]


@dataclass(frozen=True)
class ProcessGroup:
    identifier: str
    name: str
    parameter_context: str | None
    path: JsonPath
    parent: ProcessGroup | None = field(default=None, repr=False)

    @property
    def names(self) -> tuple[str, ...]:
        """Names of the Process Groups from the root of the flow down to this one."""
        parent_names = self.parent.names if self.parent else ()
        return (*parent_names, self.name)

    @property
    def identifiers_below_root(self) -> tuple[str, ...]:
        """Identifiers of the Process Groups from the first one inside the root down to this one."""
        return (*self.parent.identifiers_below_root, self.identifier) if self.parent else ()


@dataclass(frozen=True)
class PropertyDescriptor:
    """What NiFi says in the flow file about a property."""

    sensitive: bool = False
    dynamic: bool = False
    """The property was added, and its name chosen, by the author of the flow."""
    identifies_controller_service: bool = False


@dataclass(frozen=True)
class Component:
    """A Processor or a Controller Service."""

    identifier: str
    name: str
    type: str
    kind: ComponentKind
    properties: Mapping[str, str]
    """Only the properties that have a value (see ADR 0008), by their current name."""
    descriptors: Mapping[str, PropertyDescriptor]
    group: ProcessGroup
    path: JsonPath
    old_names: Mapping[str, str] = field(default_factory=dict)
    """Name in the file of the properties that have another one now, by their current name."""

    @property
    def dynamic_properties(self) -> list[str]:
        """Names of the properties added by the author of the flow."""
        return [name for name in self.properties if self.descriptor(name).dynamic]

    def descriptor(self, property_name: str) -> PropertyDescriptor:
        return self.descriptors.get(property_name, PropertyDescriptor())

    @property
    def container(self) -> tuple[str, ...]:
        """Names of the Process Groups that contain the component, from the root down."""
        return self.group.names

    @property
    def short_type(self) -> str:
        return self.type.rsplit(".", 1)[-1]

    @property
    def type_path(self) -> JsonPath:
        return (*self.path, "type")

    def property_path(self, name: str) -> JsonPath:
        return (*self.path, "properties", self.old_names.get(name, name))


@dataclass(frozen=True)
class Port:
    """Entry to a Process Group, or exit from it."""

    identifier: str
    name: str
    kind: PortKind
    group: ProcessGroup
    path: JsonPath


@dataclass(frozen=True)
class Funnel:
    identifier: str
    group: ProcessGroup
    path: JsonPath


type Connectable = Component | Port | Funnel


@dataclass(frozen=True)
class Connection:
    source: Connectable
    destination: Connectable
    relationships: tuple[str, ...]
    """Relationships of the source Processor, sorted. Empty if the source is a port or funnel."""
    path: JsonPath


@dataclass(frozen=True)
class ResolvedValue:
    """A property value with its parameter references replaced.

    ``text`` is ``None`` when a referenced parameter has no known value (see ADR 0004).
    """

    text: str | None
    parameters: tuple[Parameter, ...]


@dataclass(frozen=True)
class Flow:
    file: FlowFile
    root: ProcessGroup
    components: Sequence[Component]
    connections: Sequence[Connection]
    parameter_contexts: Mapping[str, ParameterContext]

    @property
    def processors(self) -> list[Component]:
        return [c for c in self.components if c.kind is ComponentKind.PROCESSOR]

    def identifier_path(self, component: Component) -> str:
        """An identifier of the component that no other one in the file has.

        Copies of a versioned Process Group repeat the identifiers of their contents. Only then
        are the identifiers of the Process Groups that contain the component added (ADR 0010).
        """
        if self._identifier_counts[component.identifier] == 1:
            return component.identifier
        return "/".join((*component.group.identifiers_below_root, component.identifier))

    @cached_property
    def _identifier_counts(self) -> Counter[str]:
        return Counter(component.identifier for component in self.components)

    def resolve(self, component: Component, property_name: str) -> ResolvedValue | None:
        """Value of a property with parameters resolved, or ``None`` if it is not set."""
        raw = component.properties.get(property_name)
        if raw is None:
            return None
        text: list[str] = []
        parameters: list[Parameter] = []
        known = True
        for literal, reference in _parse_parameter_references(raw):
            text.append(literal)
            if reference is None:
                continue
            parameter = self._lookup(component.group.parameter_context, reference)
            if parameter is None or parameter.value is None:
                known = False
            else:
                text.append(parameter.value)
            if parameter is not None:
                parameters.append(parameter)
        return ResolvedValue("".join(text) if known else None, tuple(parameters))

    def attribute_uses(self, component: Component, property_name: str) -> list[AttributeUse]:
        """Attributes that the Expression Language of a property uses."""
        return attribute_uses(self.expressions(component, property_name))

    def expressions(
        self, component: Component, property_name: str, *, unknown_parameter: str = ""
    ) -> Text:
        """Value of a property with its Expression Language parsed.

        As in NiFi, expressions in the value of a parameter are evaluated, and a parameter inside an
        expression is only text. Parameters without a known value do not hide the attributes: they
        are replaced with ``unknown_parameter``.
        """
        text: list[str] = []
        for fragment, is_expression in split_expressions(
            component.properties.get(property_name, "")
        ):
            if is_expression:
                text.append(fragment)
                continue
            for literal, reference in _parse_parameter_references(fragment):
                text.append(literal)
                if reference is not None:
                    parameter = self._lookup(component.group.parameter_context, reference)
                    value = parameter.value if parameter is not None else None
                    text.append(unknown_parameter if value is None else value)
        return parse("".join(text))

    def controller_service(self, component: Component, property_name: str) -> Component | None:
        """The Controller Service a property refers to, or ``None`` if it is not in the flow.

        A component can use the services of its Process Group and of the groups that contain it.
        """
        value = self.resolve(component, property_name)
        if value is None or not component.descriptor(property_name).identifies_controller_service:
            return None
        group: ProcessGroup | None = component.group
        while group is not None:
            for candidate in self.components:
                if (
                    candidate.kind is ComponentKind.CONTROLLER_SERVICE
                    and candidate.identifier == value.text
                    and candidate.group.path == group.path
                ):
                    return candidate
            group = group.parent
        return None

    def _lookup(self, context_name: str | None, parameter_name: str) -> Parameter | None:
        """Find a parameter as NiFi does: own parameters first, then inherited contexts in order."""
        visited: set[str] = set()

        def search(name: str | None) -> Parameter | None:
            if name is None or name in visited or name not in self.parameter_contexts:
                return None
            visited.add(name)
            context = self.parameter_contexts[name]
            if parameter_name in context.parameters:
                return context.parameters[parameter_name]
            for inherited in context.inherited:
                found = search(inherited)
                if found is not None:
                    return found
            return None

        return search(context_name)


def _parse_parameter_references(value: str) -> Iterator[tuple[str, str | None]]:
    """Split a value into (literal text, parameter name or None) pairs.

    ``#{name}`` and ``#{'quoted name'}`` are references. A run of ``#`` before ``{`` is an escape:
    each pair produces a literal ``#`` and an odd run ends in a reference, as in NiFi.
    """
    literal: list[str] = []
    position = 0
    while position < len(value):
        if value[position] != "#":
            literal.append(value[position])
            position += 1
            continue
        run_end = position
        while run_end < len(value) and value[run_end] == "#":
            run_end += 1
        hashes = run_end - position
        closing = value.find("}", run_end)
        if run_end >= len(value) or value[run_end] != "{" or closing == -1:
            literal.append("#" * hashes)
            position = run_end
            continue
        literal.append("#" * (hashes // 2))
        if hashes % 2 == 0:
            position = run_end
            continue
        yield "".join(literal), value[run_end + 1 : closing].strip("'")
        literal = []
        position = closing + 1
    yield "".join(literal), None


def build_flow(flow_file: FlowFile, renamed_properties: RenamedProperties | None = None) -> Flow:
    """Build the model of a flow, with the current name of the properties that were renamed."""
    root = _build_group(
        flow_file.data["flowContents"], ("flowContents",), None, renamed_properties or {}
    )
    groups = list(root.walk())
    contexts = {
        name: _build_context(name, raw)
        for name, raw in (flow_file.data.get("parameterContexts") or {}).items()
    }
    return Flow(
        file=flow_file,
        root=root.group,
        components=[component for contents in groups for component in contents.components],
        connections=[link for contents in groups for link in _build_connections(contents)],
        parameter_contexts=contexts,
    )


@dataclass(frozen=True)
class _GroupContents:
    """A Process Group with what it contains, while the flow is being built."""

    raw: Mapping[str, Any]
    group: ProcessGroup
    components: Sequence[Component]
    ports: Sequence[Port]
    funnels: Sequence[Funnel]
    children: Sequence[_GroupContents]

    def walk(self) -> Iterator[_GroupContents]:
        yield self
        for child in self.children:
            yield from child.walk()

    def connectable(self, endpoint: Mapping[str, Any]) -> Connectable | None:
        """The end of a connection of this group, found as NiFi does.

        It is in the group, or it is a port of a child group. The whole flow is not searched
        because copies of a versioned Process Group repeat the identifiers.
        """
        identifier = endpoint.get("id")
        nodes: tuple[Connectable, ...] = (*self.components, *self.ports, *self.funnels)
        for node in nodes:
            if node.identifier == identifier:
                return node
        group_identifier = endpoint.get("groupId")
        named = [c for c in self.children if c.group.identifier == group_identifier]
        for child in named or self.children:
            for port in child.ports:
                if port.identifier == identifier:
                    return port
        return None


def _build_group(
    raw: Mapping[str, Any],
    path: JsonPath,
    parent: ProcessGroup | None,
    renamed_properties: RenamedProperties,
) -> _GroupContents:
    group = ProcessGroup(
        identifier=raw.get("identifier", ""),
        name=raw.get("name", ""),
        parameter_context=raw.get("parameterContextName"),
        path=path,
        parent=parent,
    )
    return _GroupContents(
        raw=raw,
        group=group,
        components=[
            _build_component(
                component,
                kind,
                group,
                component_path,
                renamed_properties.get(component.get("type", ""), {}),
            )
            for kind in ComponentKind
            for component, component_path in _items(raw, path, kind.value)
        ],
        ports=[
            Port(
                identifier=port.get("identifier", ""),
                name=port.get("name", ""),
                kind=kind,
                group=group,
                path=port_path,
            )
            for kind in PortKind
            for port, port_path in _items(raw, path, kind.value)
        ],
        funnels=[
            Funnel(identifier=funnel.get("identifier", ""), group=group, path=funnel_path)
            for funnel, funnel_path in _items(raw, path, "funnels")
        ],
        children=[
            _build_group(child, child_path, group, renamed_properties)
            for child, child_path in _items(raw, path, "processGroups")
        ],
    )


def _build_component(
    raw: Mapping[str, Any],
    kind: ComponentKind,
    group: ProcessGroup,
    path: JsonPath,
    renamed_properties: Mapping[str, Sequence[str]],
) -> Component:
    properties = _set_properties(raw)
    descriptors = _build_descriptors(raw)
    old_names = _old_names(properties, descriptors, renamed_properties)
    current_names = {old: current for current, old in old_names.items()}
    return Component(
        identifier=raw.get("identifier", ""),
        name=raw.get("name", ""),
        type=raw.get("type", ""),
        kind=kind,
        properties={current_names.get(name, name): value for name, value in properties.items()},
        descriptors={current_names.get(name, name): value for name, value in descriptors.items()},
        group=group,
        path=path,
        old_names=old_names,
    )


def _old_names(
    properties: Mapping[str, str],
    descriptors: Mapping[str, PropertyDescriptor],
    renamed_properties: Mapping[str, Sequence[str]],
) -> dict[str, str]:
    """The properties that have an old name in the file: their current name and the old one.

    A name chosen by the author of the flow is not an old name, even if it is the same.
    """
    return {
        current_name: old_name
        for current_name, old_names in renamed_properties.items()
        if current_name not in properties
        for old_name in old_names
        if old_name in properties and not descriptors.get(old_name, PropertyDescriptor()).dynamic
    }


def _build_connections(contents: _GroupContents) -> Iterator[Connection]:
    for raw, path in _items(contents.raw, contents.group.path, "connections"):
        source = contents.connectable(raw.get("source") or {})
        destination = contents.connectable(raw.get("destination") or {})
        if source is None or destination is None:
            continue  # In a Remote Process Group, which is outside the model, or missing.
        # NiFi writes an empty relationship when the source is a port or a funnel.
        relationships = sorted(name for name in raw.get("selectedRelationships") or [] if name)
        yield Connection(source, destination, tuple(relationships), path)


def _items(
    raw: Mapping[str, Any], path: JsonPath, key: str
) -> Iterator[tuple[Mapping[str, Any], JsonPath]]:
    """The objects of a list in the file, each with its path."""
    for position, item in enumerate(raw.get(key) or []):
        yield item, (*path, key, position)


def _set_properties(component: Mapping[str, Any]) -> dict[str, str]:
    """Properties with a value: downloaded flows list the rest as null, Git snapshots omit them."""
    properties = component.get("properties") or {}
    return {name: value for name, value in properties.items() if value is not None}


def _build_descriptors(component: Mapping[str, Any]) -> dict[str, PropertyDescriptor]:
    return {
        name: PropertyDescriptor(
            sensitive=bool(raw.get("sensitive", False)),
            dynamic=bool(raw.get("dynamic", False)),
            identifies_controller_service=bool(raw.get("identifiesControllerService", False)),
        )
        for name, raw in (component.get("propertyDescriptors") or {}).items()
    }


def _build_context(name: str, raw: Mapping[str, Any]) -> ParameterContext:
    parameters = {
        parameter["name"]: Parameter(
            name=parameter["name"],
            value=parameter.get("value"),
            sensitive=bool(parameter.get("sensitive", False)),
            context=name,
            path=("parameterContexts", name, "parameters", position, "value"),
        )
        for position, parameter in enumerate(raw.get("parameters") or [])
    }
    inherited = tuple(
        reference if isinstance(reference, str) else reference.get("name", "")
        for reference in raw.get("inheritedParameterContexts") or []
    )
    return ParameterContext(name=name, parameters=parameters, inherited=inherited)
