# 12. Connections form a graph between Processors

## Context

Injection rules follow data from one Processor to another. In the flow file a connection joins two
components of a Process Group, or a component and a port of a child group. Between two Processors
there can be several connections, with ports and funnels that do not change the data.

A connection refers to its ends by identifier, and identifiers are not unique in a file: copies of
the same versioned Process Group repeat those of their contents.

## Decision

- The model contains connections, ports and funnels. The ends of a connection are found as NiFi
  does: in the Process Group of the connection first, and then in the ports of its child groups.
- `FlowGraph` answers where the data of a Processor goes. A **route** joins it to the next
  Processor through any ports and funnels, and keeps the relationships it leaves by and every
  connection it crosses.
- Components are told apart by their path in the file, which is unique.
- A Controller Service is looked up by identifier in the Process Group of the component and then in
  the groups that contain it, which are those the component can use in NiFi.
- The graph describes how the flow is connected. Which attributes the data has at each point
  depends on the Processors, and is the responsibility of the rules.

## Consequences

- Rules do not deal with ports, funnels or loops.
- Between two Processors there is one route for each connection that leaves the first one, the
  shortest. Longer alternatives through other ports or funnels are not listed, because they carry
  the same data.
- Connections with a Remote Process Group are left out, so data is not followed to or from another
  NiFi instance.
- A Controller Service defined outside the exported Process Group is unknown.
