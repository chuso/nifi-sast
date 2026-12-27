"""Where the data that leaves a Processor goes (see ADR 0012)."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass

from nifi_sast.model import Component, Connectable, Connection, Flow
from nifi_sast.source import JsonPath


@dataclass(frozen=True)
class Route:
    """The way from a Processor to the next one, through any ports and funnels between them."""

    source: Component
    destination: Component
    connections: tuple[Connection, ...]

    @property
    def relationships(self) -> tuple[str, ...]:
        """Relationships of the source Processor whose data takes this route."""
        return self.connections[0].relationships


class FlowGraph:
    def __init__(self, flow: Flow) -> None:
        # The path in the file identifies a component. Its identifier can be repeated.
        self._outgoing: defaultdict[JsonPath, list[Connection]] = defaultdict(list)
        for connection in flow.connections:
            self._outgoing[connection.source.path].append(connection)

    def routes_from(self, processor: Component) -> list[Route]:
        """The shortest route to each next Processor, for each connection that leaves this one."""
        return [
            route
            for first in self._outgoing.get(processor.path, ())
            for route in self._routes_through(processor, first)
        ]

    def downstream(self, processor: Component) -> Iterator[tuple[Route, ...]]:
        """The shortest path to each Processor that data from this one can reach.

        A Processor in a loop, such as a retry, is also downstream of itself.
        """
        visited: set[JsonPath] = set()
        pending: deque[tuple[Component, tuple[Route, ...]]] = deque([(processor, ())])
        while pending:
            current, path = pending.popleft()
            for route in self.routes_from(current):
                if route.destination.path not in visited:
                    visited.add(route.destination.path)
                    yield (*path, route)
                    pending.append((route.destination, (*path, route)))

    def _routes_through(self, source: Component, first: Connection) -> Iterator[Route]:
        visited: set[JsonPath] = set()
        pending: deque[tuple[Connection, ...]] = deque([(first,)])
        while pending:
            connections = pending.popleft()
            node: Connectable = connections[-1].destination
            if node.path in visited:
                continue
            visited.add(node.path)
            if isinstance(node, Component):
                yield Route(source, node, connections)
            else:
                pending.extend((*connections, c) for c in self._outgoing.get(node.path, ()))
