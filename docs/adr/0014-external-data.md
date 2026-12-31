# 14. External data is followed one piece at a time

## Context

Injection rules report data from another system that becomes part of a statement, a command, a path
or a URL. The data usually arrives in the content of the FlowFile, moves to an attribute, is copied
to others and is used several Processors later. Which Processors receive, extract, copy or
overwrite it is knowledge about components (ADR 0003).

## Decision

**What is followed.** There are three kinds of external data: the content, an attribute, and the
attributes whose name matches a pattern, such as `http.headers.*`. Each piece is followed on its
own through the graph (ADR 0012), with the steps where it was received or written. The steps are
shown with the finding.

**Sources.** Processors that receive data directly from other systems: HTTP, TCP and UDP servers,
and consumers of Kafka, JMS, AMQP and MQTT. Those that read files or call other systems, such as
`GetFile` or `InvokeHTTP`, are not sources: their origin is usually known, and they would add noise.

**Processors in between.** `EvaluateJsonPath` and `ExtractText` move data from the content to
attributes, and `UpdateAttribute` copies or overwrites them. `ReplaceText` writes to the content,
and only some of its strategies replace all of it. Its default one does, unless the new text
contains a reference such as `$1`. Queries, HTTP requests and Processors that fetch files also
replace the content. The rest are assumed to change nothing.

**Statements in the content.** `PutSQL` and `ExecuteSQL` execute the content of the FlowFile if
they have no statement in their properties. The finding is about the component, because there is no
property to point at.

**Commands.** `ExecuteStreamCommand` is dangerous with external data in the path of the command or in
its arguments, even if it does not run a shell: the data can be an option that changes what the
command does. NiFi separates *Command Arguments* after evaluating the attributes, so the data can also
add arguments. Only the arguments of the strategy that is selected are checked. The content of the
FlowFile is not reported: it is the standard input of the command, usually the data to process.

**Paths.** `PutFile`, `FetchFile` and `DeleteFile` are checked, wherever the data is in the path:
`../` works in any position. The name of the file that `PutFile` writes is not in a property but in
the attribute `filename`, so that finding is about the component. `ListenHTTP` takes `filename` from
a header of the request, so connecting it to `PutFile` is enough for a finding. This was tested in
NiFi 2.8.0: with *Directory* `/var/tmp`, a `filename` of `/../../../tmp/c.txt` writes `/tmp/c.txt`.
Others, such as `../../tmp/a.txt`, fail, but only because `PutFile` first writes a temporary file
with a dot before the name. *Filename* of `DeleteFile` is not checked: the Processor rejects files
outside the directory.

**URLs.** External data is only reported if it can change the server of the URL, or its port. After
the server, in the path or the query, it is very common and has less impact: the request still goes
to the same server. The server ends at the first `/`, `?` or `#` after it. Until then the data can
change it, as in `https://host${path}`, where `path` can be `.other.com`. An attribute that is not
external and a parameter without a known value are assumed not to contain the end of the server.

The URL can also be prepared in an attribute, as in `url = https://host/${id}`. Then the attribute is
followed with a mark: its external data is after the server. `${url}` is not reported, and neither is
a copy of it. If a function is applied to it, the mark is not taken into account, because the result
can be only the external part.

**What makes data safe.** Expression Language functions whose result is a number, a date or a
boolean, and being only the condition of an `ifElse`. Also `RouteOnAttribute`, if the FlowFiles of
the relationship can only have fixed values in the attribute: it is compared with `equals` or `in`,
and the values are written in the flow or are parameters. It is then as safe as if it had been
overwritten with one of them. Replacements and other validations, such as regular expressions, are
not judged: a wrong one gives a false sense of security.

**Branches.** An attribute is external if it is so in any of the ways to arrive at a Processor.
Conditions are not evaluated: except for those comparisons, data is assumed to leave by every
relationship.

## Consequences

- Data validated in another way is reported, as in `${id:matches('[0-9]+'):ifElse(${id}, '0')}`, or
  if `RouteOnAttribute` uses `matches`. It is a known false positive, and can be silenced.
- Only the attribute that is compared becomes safe. A copy made before is still external, and so is
  the content it came from.
- The comparison has to be with the whole value as it is: `${sort:toLower():equals('asc')}` and
  `equalsIgnoreCase` are not taken into account.
- A flow that receives SQL statements and executes them is reported, even if it is what its author
  wanted: whoever can send data to it controls the database.
- With the *Substitute Variables* strategy, `ReplaceText` replaces `${name}` in the content that
  arrives. That content is not in the flow file, so the attributes it uses are unknown and lost.
- A command that executes its standard input, such as `bash` without arguments, is not detected by
  INJ-02. It would be necessary to know which commands do it, and with which arguments. EXEC-01
  reports every `ExecuteStreamCommand`.
- Scripts, as in `ExecuteScript`, can read attributes and content, and use them in a command, a query
  or `eval`. This is not detected: it would be necessary to analyze the code in each language.
  EXEC-01 reports these Processors. *Script Body* does not support Expression Language, so external
  data cannot change the script itself.
- INJ-03 does not check Processors that write files in other systems, such as `PutSFTP` or
  `PutHDFS`, or *Move Destination Directory* of `FetchFile`.
- `UnpackContent` writes the path of each file of a ZIP to the attribute `path`. It is not followed,
  so using it in *Directory* is not detected.
- Data in the path of a URL is not reported, although `../` can lead to another resource of the same
  server.
- `#{base_url}${path}` is reported if the value of the parameter is not known, even if it ends with
  a slash.
- An attribute with a path, such as `path = /orders/${id}`, does not have a server and is not marked,
  so `https://host${path}` is reported. After `https://` it would be the server: the HTTP client
  ignores the additional slash.
- A number is not reported in any rule, but it can be the port of a URL, or a whole IP address.
- INJ-04 only checks `InvokeHTTP`. Other clients can also take the server from an attribute, such as
  `FetchSFTP`, `PutEmail` or `PutSQS`.
- `PutDatabaseRecord` can execute SQL stored in a field of a record. This is not detected.
- Data written by scripts, by the advanced rules of `UpdateAttribute` or by Processors that are not
  in `knowledge.yaml` is lost. Deleting attributes with `UpdateAttribute` is ignored.
- `ListenHTTP` also accepts packaged FlowFiles, whose sender can choose any attribute. This is not
  taken into account, because every attribute would be external.
- Data is not followed outside the flow, for example when it is stored in a database and read again.
- The analysis ends in flows with loops, and combinations of branches do not multiply the work:
  for each pattern, only the names overwritten in every way to arrive are kept.
