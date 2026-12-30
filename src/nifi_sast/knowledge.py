"""Knowledge about NiFi component types, declared as data (see ADR 0003)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from functools import cache
from typing import Literal

from nifi_sast._data import PACKAGE_DATA, StrictModel, load_yaml_model


class ExternalSource(StrictModel):
    """Attributes in which a Processor stores data received from another system.

    Its content is always external.
    """

    attributes: Sequence[str] = ()
    """Regular expressions that match the whole name."""

    name_pattern_property: str | None = None
    """Property with a regular expression for the names of more attributes."""

    name_prefix_property: str | None = None
    """Property with the text that is added before those names."""


class AttributeExtractor(StrictModel):
    """When a Processor writes data from the content to the attributes named by its properties."""

    relationship: str
    requires: Mapping[str, str] = {}
    """Values that other properties must have."""


class AttributeRouter(StrictModel):
    """A Processor that chooses a relationship with conditions, which are its dynamic properties."""

    strategy_property: str

    strategies: Mapping[str, Literal["property", "all", "any"]]
    """What each value of that property means: a relationship for each condition, with its name, or
    one for the FlowFiles that meet all of them, or any."""

    matched: str
    """Relationship for the FlowFiles that meet all the conditions, or any."""

    unmatched: str


class ContentWriterCase(StrictModel):
    """What a Processor writes to the content when its properties have certain values."""

    when: Mapping[str, Set[str]]
    """Properties that decide it, with the values for which this case applies."""

    properties: Sequence[str]
    """Properties whose value is written."""

    replaces: bool = False
    """Whether nothing is left of the content that arrived."""

    content_reference: str | None = None
    """Regular expression for the text that stands for that content in those properties."""


class ContentWriter(StrictModel):
    """A Processor that writes the value of its properties to the content."""

    relationship: str
    cases: Sequence[ContentWriterCase]
    """The first one that applies is used."""


class CommandRunner(StrictModel):
    """A Processor that runs a command of the operating system."""

    path_property: str

    strategy_property: str
    """Property that decides where the arguments are."""

    argument_properties: Mapping[str, str]
    """For each value of that property, a regular expression for the names of the properties with
    arguments."""


class TlsServer(StrictModel):
    """A component that accepts connections and can encrypt them."""

    ssl_property: str
    """Property with the *SSL Context Service*."""

    requires: Mapping[str, str] = {}
    """Values that other properties must have for TLS to be available."""


class Knowledge(StrictModel):
    client_url_properties: Mapping[str, list[str]]
    """Fully qualified type of each client Processor and the properties that hold a URL."""

    tls_servers: Mapping[str, TlsServer]

    tls_version_properties: Mapping[str, str]
    """Controller Services that configure TLS, and their property with the version."""

    ftp_client_processors: Set[str]

    http_header_processors: Set[str]
    """Fully qualified types that send their dynamic properties as HTTP request headers."""

    execute_code_components: Set[str]
    """Fully qualified types that require the *execute code* permission (see ADR 0007)."""

    code_properties: Mapping[str, Sequence[str]]
    """Components and their properties with a command or a script, as regular expressions."""

    external_sources: Mapping[str, ExternalSource]
    """Processors that receive data from other systems (see ADR 0014)."""

    attribute_extractors: Mapping[str, AttributeExtractor]

    attribute_writers: Mapping[str, Set[str]]
    """Processors that evaluate their dynamic properties and write them as attributes, and the
    relationships by which FlowFiles leave with them."""

    attribute_routers: Mapping[str, AttributeRouter]

    content_writers: Mapping[str, ContentWriter]

    new_content: Mapping[str, Set[str]]
    """Relationships by which FlowFiles leave with content that is not the one that arrived."""

    non_text_functions: Set[str]
    """Expression Language functions that give a number, a date or a boolean."""

    sql_properties: Mapping[str, Sequence[str]]
    """Processors and their properties with SQL statements that can use attributes."""

    sql_from_content: Mapping[str, str]
    """Processors that execute the content as SQL if the given property is not set."""

    command_runners: Mapping[str, CommandRunner]

    file_path_properties: Mapping[str, Sequence[str]]
    """Processors that use local files, and their properties with a path."""

    file_name_attributes: Mapping[str, str]
    """Processors that take the name of the file from an attribute, and not from a property."""

    jdbc_url_properties: Mapping[str, Sequence[str]]
    """Components and their properties with the URL of a database."""

    jndi_url_properties: Mapping[str, Sequence[str]]
    """Components and their properties with the URL of a JNDI provider."""

    jndi_allowed_schemes: Set[str]
    """URL schemes that NiFi allows by default in those properties (see ADR 0015)."""

    library_properties: Mapping[str, Sequence[str]]
    """Components and their properties that load Java libraries from paths or URLs."""

    renamed_properties: Mapping[str, Mapping[str, Sequence[str]]]
    """Components and, for the current name of their properties, the ones they had before."""


@cache
def load_knowledge() -> Knowledge:
    return load_yaml_model(PACKAGE_DATA / "knowledge.yaml", Knowledge)
