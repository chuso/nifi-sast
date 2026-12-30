# 3. NiFi knowledge and rule metadata as data, rule logic as code

## Context

The tool needs two kinds of NiFi knowledge. The structure of a flow (file layout, nested Process
Groups, ports, parameters, Expression Language) is common to all components and changes little
between NiFi versions. Knowledge about component types (which Processors are clients and which
property holds their URL, which ones receive external data, which properties are sinks) is what
rules use and what grows when rules are extended.

## Decision

- Flow structure lives in code, in the flow model.
- Component knowledge is declared in YAML files shipped with the package, validated with Pydantic.
- Properties are declared with their current name. NiFi has renamed many of them between 2.x
  versions, and it changes the names when it imports an older flow. The model does the same with
  the old names declared in `renamed_properties`, so rules only see the current ones.
- The rule catalog (identifier, name, severity, CWE, description and remediation) is also YAML.
- Each rule is a small Python module that only contains detection logic and combines the model
  with component knowledge.

## Consequences

Adding a Processor to an existing rule only requires editing YAML. Reviewing what a rule detects
means reading short logic and the data it uses.

When a property is added to the knowledge, its old names have to be added too. They are in the
source of NiFi, in the calls to `renameProperty` of the `migrateProperties` method of the component
and of the classes it extends. The list was made with NiFi 2.8.0, and 2.13.0 has no other names for
these properties. If NiFi renames one again, the previous current name becomes an old one.
A NiFi 2.8.0 instance that imports a flow with the old names gives the same current ones. It did not
have `HadoopDBCPConnectionPool` nor `TinkerpopClientService`, which were only checked in the source.

Findings, and the entries that silence them, use the current name. It is usually the one that the
NiFi user interface already showed when the property had the old name.
