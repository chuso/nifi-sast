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
- The rule catalog (identifier, name, severity, CWE, description and remediation) is also YAML.
- Each rule is a small Python module that only contains detection logic and combines the model
  with component knowledge.

## Consequences

Adding a Processor to an existing rule only requires editing YAML. Reviewing what a rule detects
means reading short logic and the data it uses.
