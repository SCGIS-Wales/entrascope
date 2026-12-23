"""Configuration loading.

This is the only module that opens a YAML file. Every other module receives
configuration as an argument or asks :func:`load_config` for it, and that
function caches its result.

Each file is validated against a schema at load time, so a malformed file fails
immediately with a readable message rather than at the point of use.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from entrascope.models import ConfigError
from entrascope.sanitise import bounded

#: Environment variable that overrides where configuration is read from.
CONFIG_DIR_VARIABLE = "ENTRASCOPE_CONFIG_DIR"

#: Directory of packaged configuration inside an installed wheel.
PACKAGED_CONFIG_DIRNAME = "_config"

#: Where an engineer's own configuration lives. Outside the package, so that
#: upgrading never touches it, and layered over the packaged defaults, so that
#: a release adding a setting does not break a file written before it existed.
USER_CONFIG_DIRNAME = "entrascope"

#: File that marks a directory as a configuration directory.
SENTINEL_FILE = "endpoints.yaml"


# framework contract: pydantic requires model classes for schema validation.
# These carry no behaviour. All logic lives in the free functions below.
class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="allow")


class AuthorityVersion2(_Frozen):
    issuer_template: str
    token_endpoint_template: str
    authorize_endpoint_template: str
    jwks_uri_template: str
    oidc_discovery_template: str


class AuthorityVersion1(_Frozen):
    issuer_template: str
    token_endpoint_template: str


class Authority(_Frozen):
    base_url: str
    v2: AuthorityVersion2
    v1: AuthorityVersion1


class GraphEndpoints(_Frozen):
    base_url: str
    version: str
    beta_version: str
    scope: str
    resource_app_id: str
    paths: dict[str, str]
    expansions: dict[str, str]


class AzureEndpoints(_Frozen):
    arm_base_url: str
    arm_api_version: str
    diagnostic_settings_api_version: str
    tenants_api_version: str
    arm_scope: str
    log_analytics_scope: str
    paths: dict[str, str]


class Portal(_Frozen):
    base_url: str
    application: str
    application_by_object: str
    enterprise_application: str
    user: str
    group: str
    audit_logs: str
    sign_in_logs: str


class Releases(_Frozen):
    latest_url: str
    page_url: str
    package_name: str


class ProtectedResourceMetadata(_Frozen):
    well_known_path: str


class Endpoints(_Frozen):
    graph: GraphEndpoints
    azure: AzureEndpoints
    authority: Authority
    portal: Portal
    releases: Releases
    protected_resource_metadata: ProtectedResourceMetadata


class DiagnosticCategory(_Frozen):
    name: str
    table: str
    minimum_licence: str
    description: str


class SignInKind(_Frozen):
    graph_filter: str
    diagnostic_category: str
    kql_template: str
    graph_beta: bool = False


class SignInFilters(_Frozen):
    """The Graph clauses applied to every sign in kind alike."""

    #: Narrows to one application. A filter applied after the rows arrive can
    #: only narrow the newest rows.
    graph_app_template: str = ""
    #: Narrows to a period, for the same reason.
    graph_since_template: str = ""
    #: Keeps only the sign ins that failed.
    graph_failures_filter: str = ""
    #: What to sort by. A log read without an order is a log read in whatever
    #: order the service felt like.
    graph_order_by: str = ""


class LogQuery(_Frozen):
    graph_filter_template: str
    diagnostic_category: str
    kql_template: str
    graph_supported: bool = True
    graph_since_template: str = ""
    graph_target_template: str = ""
    graph_order_by: str = ""


class LogDefaults(_Frozen):
    lookback_hours: int
    row_limit: int
    max_row_limit: int
    max_lookback_hours: int


class Tables(_Frozen):
    diagnostic_categories: tuple[DiagnosticCategory, ...]
    audit_categories: dict[str, str]
    default_audit_category: str
    sign_in_filters: SignInFilters
    sign_in_kinds: dict[str, SignInKind]
    log_queries: dict[str, LogQuery]
    workspace_id: str = ""
    defaults: LogDefaults


class HttpSettings(_Frozen):
    connect_timeout_seconds: float
    read_timeout_seconds: float
    user_agent: str
    pool_connections: int
    pool_maxsize: int


class RetrySettings(_Frozen):
    total: int
    connect: int
    read: int
    status: int
    backoff_factor: float
    backoff_max_seconds: float
    respect_retry_after_header: bool
    status_forcelist: tuple[int, ...]
    allowed_methods: tuple[str, ...]


class NetworkSettings(_Frozen):
    trust_environment: bool
    verify_tls: bool
    proxy_variables: tuple[str, ...]
    no_proxy_variables: tuple[str, ...]
    ca_bundle_variables: tuple[str, ...]
    ca_directory_variables: tuple[str, ...]


class UpgradeSettings(_Frozen):
    attempts: int
    wait_seconds: float
    timeout_seconds: float


class ConcurrencySettings(_Frozen):
    max_workers: int


class PagingSettings(_Frozen):
    page_size: int
    max_pages: int
    max_objects: int = 2000
    no_page_size: tuple[str, ...] = ()


class Retry(_Frozen):
    http: HttpSettings
    retry: RetrySettings
    network: NetworkSettings
    upgrade: UpgradeSettings
    concurrency: ConcurrencySettings
    paging: PagingSettings


class ExpirySettings(_Frozen):
    warning_days: int


class TimestampDisplay(_Frozen):
    decimals: int
    zone: str


class Chooser(_Frozen):
    background: str
    foreground: str
    highlight: str
    heading: str
    hint: str
    tones: dict[str, str]


class Stream(_Frozen):
    interval_seconds: int
    timeout_seconds: float
    poll_events: int
    maximum_rows: int
    skip_kinds: tuple[str, ...]
    severity_tones: dict[str, str]


class Display(_Frozen):
    timestamp: TimestampDisplay
    guest_marker: str
    wrapping_columns: tuple[str, ...]
    colours: dict[str, str]
    chooser: Chooser
    stream: Stream


class FindingRule(_Frozen):
    severity: str
    detail: str
    remediation: str
    docs_url: str


class FindingRules(_Frozen):
    audit_failure_results: tuple[str, ...]
    insecure_redirect_scheme: str
    local_hosts: tuple[str, ...]
    no_owner: FindingRule
    insecure_redirect: FindingRule
    assignment_required: FindingRule
    disabled_principal: FindingRule
    token_version_one: FindingRule
    missing_admin_consent: FindingRule
    user_consent_only: FindingRule
    assignment_without_group: FindingRule
    confidential_client_marked_public: FindingRule
    public_client_not_marked_public: FindingRule
    saml_without_expiry_notification: FindingRule
    claims_policy_without_accept_mapped_claims: FindingRule


class Classification(_Frozen):
    service_principal_types: dict[str, str]
    single_sign_on_modes: dict[str, str]
    gallery_tags: tuple[str, ...]
    integrated_app_tag: str
    credential_types: dict[str, str]
    target_types: dict[str, str]
    first_party_owner_tenants: tuple[str, ...]
    audiences: dict[str, str]
    resource_access_types: dict[str, str]
    consent_types: dict[str, str]
    admin_consent_scope_type: str
    principal_types: dict[str, str]
    membership_types: dict[str, str]
    access_bearing_membership: str
    claims_mapping_policy_kind: str
    default_access_app_role_id: str
    hidden_from_the_chooser: tuple[str, ...] = ()


class Fields(_Frozen):
    application: dict[str, str]
    service_principal: dict[str, str]
    pre_authorized_application: dict[str, str]
    policy: dict[str, str]
    chooser_select: dict[str, tuple[str, ...]]
    app_role_assignment: dict[str, str]
    oauth2_permission_grant: dict[str, str]
    membership: dict[str, str]
    credential: dict[str, str]
    sign_in: dict[str, str]
    audit: dict[str, str]
    expiry: ExpirySettings
    display: Display
    findings: FindingRules
    classification: Classification


class RedactionPattern(_Frozen):
    name: str
    regex: str


class Redaction(_Frozen):
    placeholder: str
    keys: tuple[str, ...]
    patterns: tuple[RedactionPattern, ...]


class SurfaceLogging(_Frozen):
    format: str | None = None
    destination: str | None = None


class UpdateCheck(_Frozen):
    enabled: bool
    interval_hours: int
    timeout_seconds: float
    cache_file: str
    disable_variable: str


class Logging(_Frozen):
    level: str
    format: str
    destination: str
    quiet_loggers: dict[str, str] = {}
    surfaces: dict[str, SurfaceLogging]
    context_fields: tuple[str, ...]
    redaction: Redaction
    update_check: UpdateCheck


class CredentialFileSettings(_Frozen):
    directory: str
    filename: str
    environment_variable: str = "ENTRASCOPE_CREDENTIAL_FILE"
    required_directory_mode: str
    required_file_mode: str
    #: What is offered when the configured file is not there.
    discovery_glob: str = "*.json"
    keys: dict[str, str]


class CertificateSettings(_Frozen):
    """A certificate in place of a secret, which Entra accepts for either."""

    keys: dict[str, str]
    required_file_mode: str
    resolve_relative_to_directory: bool = True
    #: Used when the credential file names no certificate of its own.
    default_path: str = ""


class EnvironmentSettings(_Frozen):
    client_id: str
    secret: str
    tenant_id: str
    certificate_path: str = ""
    certificate_password: str = ""


class SourceSettings(_Frozen):
    order: tuple[str, ...]
    enabled: dict[str, bool]
    identity_kind: dict[str, str]


class BannerSettings(_Frozen):
    """The line printed at the start of a run naming what is in force."""

    enabled: bool = True
    colour: str = "red"
    destination: str = "stderr"
    formats: tuple[str, ...] = ("table",)
    prefix: str = "credentials:"


class Credentials(_Frozen):
    file: CredentialFileSettings
    certificate: CertificateSettings
    environment: EnvironmentSettings
    sources: SourceSettings
    kinds: dict[str, str]
    banner: BannerSettings


class TransportSettings(_Frozen):
    host: str
    port: int
    path: str
    base_url: str
    local_base_url: str


class CorsSettings(_Frozen):
    allowed_origins: tuple[str, ...]
    allowed_methods: tuple[str, ...]
    allowed_headers: tuple[str, ...]
    allow_credentials: bool


class RateLimitSettings(_Frozen):
    enabled: bool
    requests_per_second: float
    burst: int


class AuthorisationSettings(_Frozen):
    identifier_uri: str
    identifier_uri_template: str
    required_scopes: tuple[str, ...]
    strict_audience: bool
    resource_name: str
    resource_documentation: str


class ProtocolSettings(_Frozen):
    expected_version: str


class ServerEnvironment(_Frozen):
    tenant_id: str
    client_id: str
    identifier_uri: str
    base_url: str


class AssessSurface(_Frozen):
    """Whether the remote server answers from stored assessments, and for whom."""

    enabled: bool = False
    required_role: str = ""


class Server(_Frozen):
    transport: TransportSettings
    #: Off where a file written before this existed says nothing about it.
    assess: AssessSurface = AssessSurface()
    health_path: str
    cors: CorsSettings
    rate_limit: RateLimitSettings
    authorisation: AuthorisationSettings
    protocol: ProtocolSettings
    environment: ServerEnvironment


class ErrorEntry(_Frozen):
    meaning: str
    remediation: str
    docs_url: str
    likely_cause: str | None = None


class ErrorCodes(_Frozen):
    defaults: ErrorEntry
    errors: dict[str, ErrorEntry]


class GraphPermission(_Frozen):
    name: str
    app_role_id: str
    consent: str
    required: bool
    purpose: str
    privileged: bool = False


class DirectoryRole(_Frozen):
    name: str
    template_id: str
    sufficient: bool | str


class CapabilityRequirement(_Frozen):
    graph_permission: str | None = None
    diagnostic_category: str | None = None
    licence: str | None = None
    azure_role: str | None = None


class Capability(_Frozen):
    id: str
    requires: CapabilityRequirement
    remediation: str
    docs_url: str


class AppTypeRule(_Frozen):
    name: str
    when: dict[str, Any]
    description: str


class AppTypeVocabulary(_Frozen):
    status: str
    derived_from: str


class Provisioning(_Frozen):
    platform_types: tuple[str, ...]
    app_type_vocabulary: AppTypeVocabulary
    app_types: tuple[AppTypeRule, ...]
    outside_the_vocabulary: dict[str, str]


class Licences(_Frozen):
    p2_service_plans: tuple[str, ...]
    p1_service_plans: tuple[str, ...]
    free_label: str


class AssessorIdentity(_Frozen):
    """What the posture assessment needs, and what it refuses to run with."""

    docs_url: str
    read_only_permission: str
    read_only_roles: tuple[str, ...]
    permissions: tuple[GraphPermission, ...]


class Capabilities(_Frozen):
    graph_permissions: tuple[GraphPermission, ...]
    delegated_equivalents: tuple[str, ...]
    directory_roles: tuple[DirectoryRole, ...]
    capabilities: tuple[Capability, ...]
    provisioning: Provisioning
    licences: Licences
    lookup_permissions: dict[str, str]
    assess: AssessorIdentity


class ListenerSettings(_Frozen):
    """The loopback listener that catches one redirect and then stops."""

    host: str
    bind_host: str
    path: str
    port_range: tuple[int, int]
    refuse_ports: tuple[int, ...]
    timeout_seconds: float
    read_timeout_seconds: float
    max_request_bytes: int


class PkceSettings(_Frozen):
    """Proof key for code exchange, and the state that goes with it."""

    method: str
    verifier_bytes: int
    state_bytes: int


class AuthorizeSettings(_Frozen):
    """What is asked of the authorize endpoint."""

    response_type: str
    response_mode: str
    default_scopes: tuple[str, ...]
    prompt: str = ""


class TokenSettings(_Frozen):
    """What is asked of the token endpoint."""

    grant_type: str


class BrowserSettings(_Frozen):
    """Whether the browser is opened, or only the address printed."""

    open_automatically: bool


class PageSettings(_Frozen):
    """What the browser is shown once it has been redirected back."""

    success_title: str
    success_body: str
    failure_title: str
    failure_body: str
    ignored_title: str
    ignored_body: str


class OAuth(_Frozen):
    """Everything the sign in attempt needs that is not an endpoint."""

    listener: ListenerSettings
    pkce: PkceSettings
    authorize: AuthorizeSettings
    token: TokenSettings
    browser: BrowserSettings
    pages: PageSettings


class CollectionSettings(_Frozen):
    """Where a run is written and how hard Microsoft Graph is asked."""

    directory: str
    directory_mode: str
    file_mode: str
    batch_size: int
    concurrency: int
    max_retries: int
    retry_delay_seconds: float
    max_delay_seconds: float
    retry_statuses: tuple[int, ...]
    max_pages: int
    never_stored: tuple[str, ...]
    dns_timeout_seconds: float
    dns_workers: int


class SourceSpec(_Frozen):
    """One Microsoft Graph source the assessment reads."""

    phase: int
    path: str
    permission: str
    beta: bool = False
    query: dict[str, str] = {}
    licence: str = "Free"
    per: str = ""
    single: bool = False
    canary: bool = False
    max_pages: int = 0
    ambiguous_when_empty: str = ""
    #: Without the licence there can be nothing to find, so silence is an answer.
    unlicensed_means_none: bool = False
    columns: dict[str, str] = {}


class AssessSources(_Frozen):
    """Every source, and the names inside their payloads."""

    collection: CollectionSettings
    unlicensed_codes: tuple[str, ...]
    unlicensed_phrases: tuple[str, ...]
    unity_inventory: dict[str, str]
    sources: dict[str, SourceSpec]
    nested: dict[str, dict[str, str]]


class Thresholds(_Frozen):
    """The numbers the checks compare against."""

    expiring_days: int
    clean_up_days: int
    max_secret_days: int
    max_certificate_days: int
    unused_grace_days: int
    dormant_days: int
    decision_max_age_days: int
    max_access_token_minutes: int
    trial_days: int
    age_bands: tuple[int, ...]
    workload_identity_plans: tuple[str, ...]
    policy_sets: dict[str, tuple[str, ...]]


class TierDataset(_Frozen):
    """The published tiering that collection downloads and checks."""

    name: str
    version: str
    url: str
    sha256: str
    id: str
    tier: str


class BespokeLevels(_Frozen):
    """The naming convention: which last segments mean which level."""

    read: tuple[str, ...]
    write: tuple[str, ...]
    admin: tuple[str, ...]


class LevelRules(_Frozen):
    """How a name says what a permission lets its holder do."""

    separators: str
    ignored_suffixes: tuple[str, ...]
    bespoke: BespokeLevels
    microsoft: dict[str, str]


class Approved(_Frozen):
    """The identities Enterprise Security has accepted."""

    tier_zero_holders: tuple[str, ...]
    creators: dict[str, tuple[str, ...]]


class Tiers(_Frozen):
    """How a permission is tiered."""

    dataset: TierDataset
    microsoft_graph: str
    retired_graph: str
    curated: dict[str, dict[str, str]]
    delegated_tier_zero: tuple[str, ...]
    tier_zero_roles: tuple[str, ...]
    levels: LevelRules
    approved: Approved


class PermissionPowers(_Frozen):
    """What one permission confers, over the tenant and over what it owns."""

    tenant: tuple[str, ...] = ()
    owned: tuple[str, ...] = ()


class Powers(_Frozen):
    """What can be done to the identity system, and what confers it."""

    powers: dict[str, str]
    permissions: dict[str, PermissionPowers]
    looks_like_a_power: str
    reviewed: tuple[str, ...]
    actions: dict[str, tuple[str, ...]]
    tier_zero_powers: tuple[str, ...]
    looks_like_a_power_action: str
    reviewed_actions: tuple[str, ...]


class PolicyKind(_Frozen):
    """One kind of policy: where it is read and what it is attached to."""

    source: str
    targets: str
    root: str
    tenant_default: bool = False


class RetirementNames(_Frozen):
    """Words that suggest an application was never meant to stay."""

    words: tuple[str, ...]
    whole_words: tuple[str, ...]
    harmless: tuple[str, ...]


class PolicyRules(_Frozen):
    """What makes a custom policy a risk."""

    kinds: dict[str, PolicyKind]
    names: dict[str, str | tuple[str, ...]]
    identity_claims: tuple[str, ...]
    unverified_attributes: tuple[str, ...]
    weak_algorithms: tuple[str, ...]
    built_in_consent_policy: str
    consent_action: str
    unlimited: tuple[str, ...]
    permission_sources: tuple[str, ...]
    retirement: RetirementNames


class ClassRules(_Frozen):
    """How an object is classed."""

    unity_unique_name: str
    assessed_classes: tuple[str, ...]
    #: The score below which nothing is a Trusted Peer.
    trusted_score: int
    #: The highest level each posture may take part in. Absent means none.
    highest_level: dict[str, Literal["none", "read", "write", "admin"]]
    #: Applications whose owner has shown that the API validates tokens.
    token_validation_proven: tuple[str, ...]


Gate = Literal[
    "hard",
    "hard-peer",
    "hard-consumer",
    "hard-producer",
    "hard-delegated",
    "advisory",
    "review",
    "note",
    "tenant",
]


class CheckSpec(_Frozen):
    """One check: what it needs, what it finds and what to do about it."""

    title: str
    gate: Gate
    needs: tuple[str, ...]
    action: str
    query: str
    #: The subjects it applies to. Empty means the tenant as a whole.
    scope: str = "s.assessed = 1"
    #: It finds something missing, so it says nothing where a source is.
    absence: bool = False
    #: A tenant control without which the check cannot be made.
    requires: str = ""
    #: Finds the applications it cannot be made for, and the reason for each.
    undecided: str = ""
    #: Whether not having made it is a reason to refuse a grant.
    blocks_unseen: bool = True


class Checks(_Frozen):
    """The catalogue."""

    severities: dict[Gate, Literal["error", "warning", "note"]]
    score: dict[Gate, int]
    delegated_blockers: tuple[str, ...]
    checks: dict[str, CheckSpec]


class ViewSpec(_Frozen):
    """One view over a run, shared by every surface that shows it."""

    title: str
    noun: str
    needs: tuple[str, ...]
    columns: tuple[str, ...]
    query: str


class DocumentSpec(_Frozen):
    """One register, written from one view."""

    view: str
    formats: tuple[Literal["csv", "markdown"], ...]


class SummarySection(_Frozen):
    """One table in the summary."""

    title: str
    query: str


class DriftSpec(_Frozen):
    """One kind of thing compared between two runs."""

    query: str
    needs: tuple[str, ...]
    key: tuple[str, ...]
    shown: tuple[str, ...]
    compared: tuple[str, ...] = ()


class Reports(_Frozen):
    """What each view and register shows."""

    documents: dict[str, DocumentSpec]
    summary: tuple[SummarySection, ...]
    drift: dict[str, DriftSpec]
    views: dict[str, ViewSpec]


class ServiceNowExport(_Frozen):
    """How a request is worded."""

    file: str
    severities: tuple[str, ...]
    line: str
    fields: dict[str, str]


class SplunkExport(_Frozen):
    """Which views are written as events."""

    file: str
    source: str
    views: dict[str, str]


class Exports(_Frozen):
    """The files written for other systems."""

    servicenow: ServiceNowExport
    splunk: SplunkExport


class AssessConfig(_Frozen):
    """The policy of the posture assessment, from config/assess."""

    sources: AssessSources
    thresholds: Thresholds
    tiers: Tiers
    powers: Powers
    classes: ClassRules
    policies: PolicyRules
    exports: Exports
    checks: Checks
    reports: Reports


class Config(_Frozen):
    """Every configuration file, validated, plus the directory they came from."""

    root: Path
    #: The shipped defaults this was layered over, when it was layered at all.
    defaults_root: Path | None = None
    endpoints: Endpoints
    tables: Tables
    retry: Retry
    fields: Fields
    logging: Logging
    credentials: Credentials
    server: Server
    error_codes: ErrorCodes
    capabilities: Capabilities
    oauth: OAuth


def user_config_dir(home: Path | None = None) -> Path:
    """Return where an engineer's own configuration belongs.

    Outside the package, because everything inside one is replaced when it is
    upgraded, and somebody who edited a file there would lose the edit without
    being told.
    """
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else (home or Path.home()) / ".config"
    return root / USER_CONFIG_DIRNAME


#: Where a browser on this platform puts what somebody downloads. Windows and
#: the desktop Linuxes agree with macOS on the name, and XDG_DOWNLOAD_DIR wins
#: where a desktop has been set up to disagree.
DOWNLOADS_DIRNAME = "Downloads"
DOWNLOADS_VARIABLE = "XDG_DOWNLOAD_DIR"


def downloads_dir(home: Path | None = None) -> Path:
    """Return where to put a copy somebody is meant to open and read.

    A configuration directory is the right place for a file that is meant to
    take effect and the wrong place for one somebody wants to look at. Where
    there is no downloads directory, the home directory is where a file is
    still findable.
    """
    named = os.environ.get(DOWNLOADS_VARIABLE)
    if named:
        return Path(named).expanduser()
    base = home or Path.home()
    candidate = base / DOWNLOADS_DIRNAME
    return candidate if candidate.is_dir() else base


def packaged_config_dir() -> Path:
    """Return the configuration carried inside the installed package."""
    return Path(__file__).resolve().parent / PACKAGED_CONFIG_DIRNAME


def repository_config_dir() -> Path:
    """Return the configuration in a development checkout."""
    return Path(__file__).resolve().parents[2] / "config"


def candidate_directories(explicit: Path | None = None) -> tuple[Path, ...]:
    """Return the directories to search for configuration, in order.

    The environment variable comes first, then the engineer's own directory,
    then configuration packaged inside the installed distribution, then the
    repository directory, which is what a development checkout uses. An
    explicit path is not a candidate: it is required, and
    :func:`find_config_dir` fails rather than searching past it.
    """
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    from_environment = os.environ.get(CONFIG_DIR_VARIABLE)
    if from_environment:
        candidates.append(Path(from_environment))
    candidates.append(user_config_dir())
    candidates.append(packaged_config_dir())
    candidates.append(repository_config_dir())
    return tuple(candidates)


def defaults_directory() -> Path | None:
    """Return the directory holding the shipped defaults, if there is one."""
    for candidate in (packaged_config_dir(), repository_config_dir()):
        if (candidate / SENTINEL_FILE).is_file():
            return candidate
    return None


def merge(defaults: Any, overrides: Any) -> Any:
    """Layer one mapping over another, key by key.

    A file an engineer wrote is layered over the shipped defaults rather than
    replacing them, so a release that adds a setting works with a file written
    before that setting existed. A list is replaced whole, because half of
    somebody's list of endpoints merged with half of ours would be nobody's
    list.
    """
    if isinstance(defaults, Mapping) and isinstance(overrides, Mapping):
        merged = dict(defaults)
        for key, value in overrides.items():
            merged[key] = merge(merged.get(key), value) if key in merged else value
        return merged
    return overrides


def find_config_dir(explicit: Path | None = None) -> Path:
    """Return the directory that holds configuration.

    A directory named explicitly is required rather than preferred. Falling
    through to another directory after the engineer named one would answer a
    question they did not ask.
    """
    if explicit is not None:
        named = Path(explicit)
        if (named / SENTINEL_FILE).is_file():
            return named
        raise ConfigError(
            f"The configuration directory {named} does not hold {SENTINEL_FILE}."
        )
    candidates = candidate_directories()
    for candidate in candidates:
        if (candidate / SENTINEL_FILE).is_file():
            return candidate
        # A directory of somebody's own need hold only the files they changed,
        # because the rest comes from the defaults underneath it.
        if candidate == user_config_dir() and any(candidate.glob("*.yaml")):
            return candidate
    searched = ", ".join(str(path) for path in candidates)
    raise ConfigError(
        f"No configuration directory found. Searched {searched}. "
        f"Set {CONFIG_DIR_VARIABLE} to the directory holding {SENTINEL_FILE}."
    )


def read_yaml(path: Path) -> dict[str, Any]:
    """Parse one YAML file into a mapping."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise ConfigError(f"{path.name} is not valid YAML: {error}") from error
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name} must contain a mapping at the top level.")
    return data


def read_text_file(path: Path) -> str:
    """Return the contents of a text file inside the configuration directory."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error


def load_kql(name: str, config: Config) -> str:
    """Return one KQL template by file name, without its extension."""
    path = config.root / "kql" / f"{name}.kql"
    if not path.is_file() and config.defaults_root is not None:
        path = config.defaults_root / "kql" / f"{name}.kql"
    if not path.is_file():
        available = sorted(p.stem for p in (config.root / "kql").glob("*.kql"))
        raise ConfigError(
            f"No KQL template named {name}. Available templates: {available}."
        )
    return read_text_file(path)


#: Characters that end a KQL string literal or start an escape inside one.
KQL_ESCAPES = {"\\": "\\\\", '"': '\\"', "'": "\\'"}

#: A parameter longer than this is a mistake or an attack, not a name.
MAX_PARAMETER = 512


def kql_literal(value: str) -> str:
    """Return a value safe to place inside a quoted KQL string.

    The templates place parameters inside double quotes. A quote or a backslash
    would end or extend the literal, letting a value rewrite the predicate it
    was meant to be matched by, and KQL can express a great deal more than a
    filter. Control characters are removed and the length is bounded.
    """
    cleaned = bounded(value, MAX_PARAMETER)
    return "".join(KQL_ESCAPES.get(character, character) for character in cleaned)


def kql_parameter(value: object) -> object:
    """Return one parameter ready for substitution.

    A number is coerced, so a template expecting a row count cannot be handed a
    fragment of query. Anything else is escaped as a string.
    """
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int | float):
        return value
    return kql_literal(str(value))


#: A KQL identifier: a table or a column name. Nothing else may be substituted
#: into a template unquoted.
KQL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def kql_identifier(value: str, what: str) -> str:
    """Return a name safe to substitute into a template unquoted.

    A table name is an identifier, not a string, so it cannot be quoted and
    escaped like every other parameter. What makes that safe is that it comes
    from configuration and is checked here against the shape an identifier is
    allowed to have, so a template can never be handed a fragment of query.
    """
    if not KQL_IDENTIFIER.match(value):
        raise ConfigError(
            f"{value!r} is not a valid {what}. A table or column name may hold "
            "only letters, digits and underscores, and may not begin with a "
            "digit. Correct it in config/tables.yaml."
        )
    return value


def render_kql(
    template: str,
    parameters: dict[str, object],
    identifiers: Mapping[str, str] | None = None,
) -> str:
    """Substitute named parameters into a KQL template.

    Queries are never assembled by concatenation, and every value is escaped
    here rather than at the call sites, because a call site is a place to
    forget.

    Identifiers are the exception and are named separately so that the
    exception is deliberate rather than accidental. A table name cannot be a
    quoted literal, so each one is validated against the shape a name is
    allowed to have and substituted as it is.
    """
    substitutions: dict[str, object] = {
        name: kql_parameter(value) for name, value in parameters.items()
    }
    for name, value in (identifiers or {}).items():
        substitutions[name] = kql_identifier(value, name)
    try:
        return template.format(**substitutions)
    except KeyError as error:
        raise ConfigError(
            f"KQL template needs a parameter that was not supplied: {error}."
        ) from error


def read_layered(directory: Path, name: str, defaults: Path | None) -> dict[str, Any]:
    """Read one file, layered over the shipped default of the same name.

    A directory of an engineer's own holds whatever they chose to change. Every
    other setting comes from the defaults, so an upgrade that adds one is
    picked up without them touching anything, and a file written two releases
    ago keeps working.
    """
    theirs = read_yaml(directory / name) if (directory / name).is_file() else {}
    if defaults is None or defaults == directory or not (defaults / name).is_file():
        return theirs
    layered = merge(read_yaml(defaults / name), theirs)
    return layered if isinstance(layered, dict) else theirs


def layered_over_defaults(directory: Path) -> Path | None:
    """Return the defaults this directory is layered over, if any.

    A directory named explicitly is authoritative and stands alone. The
    engineer's own directory is layered, because it is a set of changes rather
    than a replacement.
    """
    return defaults_directory() if directory == user_config_dir() else None


def effective(config: Config) -> dict[str, Any]:
    """Return the configuration in use, and the full paths it was read from.

    Somebody asking what the configuration is wants both halves of the answer:
    the values the tool is actually using, and where they came from, so that
    the file to edit is named rather than guessed at.
    """
    files = sorted(item.name for item in config.root.glob("*.yaml"))
    return {
        "sources": {
            "in_use": str(config.root.resolve()),
            "layered_over": (
                str(config.defaults_root.resolve()) if config.defaults_root else None
            ),
            "files": [str((config.root / name).resolve()) for name in files],
            "searched_in_order": [
                str(candidate.resolve()) for candidate in candidate_directories()
            ],
        },
        "settings": config.model_dump(mode="json", exclude={"root", "defaults_root"}),
    }


def build_config(directory: Path) -> Config:
    """Validate every configuration file in one directory."""
    defaults = layered_over_defaults(directory)
    try:
        return Config.model_validate(
            {
                "root": directory,
                "defaults_root": defaults,
                "endpoints": read_layered(directory, "endpoints.yaml", defaults),
                "tables": read_layered(directory, "tables.yaml", defaults),
                "retry": read_layered(directory, "retry.yaml", defaults),
                "fields": read_layered(directory, "fields.yaml", defaults),
                "logging": read_layered(directory, "logging.yaml", defaults),
                "credentials": read_layered(directory, "credentials.yaml", defaults),
                "server": read_layered(directory, "server.yaml", defaults),
                "error_codes": read_layered(directory, "error-codes.yaml", defaults),
                "capabilities": read_layered(directory, "capabilities.yaml", defaults),
                "oauth": read_layered(directory, "oauth.yaml", defaults),
            }
        )
    except ValidationError as error:
        raise ConfigError(
            f"Configuration in {directory} failed validation:\n{error}"
        ) from error


@lru_cache(maxsize=8)
def _load_cached(directory: Path) -> Config:
    """Load and cache one configuration directory."""
    return build_config(directory)


def load_config(explicit: Path | None = None) -> Config:
    """Return the validated configuration, loading it at most once per directory."""
    return _load_cached(find_config_dir(explicit))


#: Where the assessment policy lives inside a configuration directory, and the
#: file each part of it comes from.
ASSESS_DIRNAME = "assess"
ASSESS_FILES = {
    "sources": "sources.yaml",
    "thresholds": "thresholds.yaml",
    "tiers": "tiers.yaml",
    "powers": "powers.yaml",
    "classes": "classes.yaml",
    "policies": "policies.yaml",
    "exports": "exports.yaml",
    "checks": "checks.yaml",
    "reports": "reports.yaml",
}


@lru_cache(maxsize=8)
def _load_assess(directory: Path, defaults: Path | None) -> AssessConfig:
    """Load and cache the assessment policy of one directory."""
    parts = {
        key: read_layered(directory, f"{ASSESS_DIRNAME}/{name}", defaults)
        for key, name in ASSESS_FILES.items()
    }
    absent = [ASSESS_FILES[key] for key, value in parts.items() if not value]
    if absent:
        raise ConfigError(
            f"{directory / ASSESS_DIRNAME} does not hold {', '.join(absent)}, which "
            "the posture assessment needs. Copy them with entrascope config export."
        )
    try:
        return AssessConfig.model_validate(parts)
    except ValidationError as error:
        raise ConfigError(
            f"Configuration in {directory / ASSESS_DIRNAME} failed validation:\n{error}"
        ) from error


def load_assess_config(config: Config) -> AssessConfig:
    """Return the assessment policy, read only when an assessment asks for it.

    Every command loads the rest of the configuration, and none of them should
    pay for the policy of a feature it is not using.
    """
    return _load_assess(config.root, config.defaults_root)


def assess_policy_files(config: Config) -> dict[str, bytes]:
    """Return the assessment policy in force, as the files it came from.

    A shipped default and an engineer's own copy of the same file are both
    kept, because the answer came from one layered over the other.
    """
    layers = {"defaults": config.defaults_root, "own": config.root}
    return {
        f"{layer}/{name}": path.read_bytes()
        for layer, root in layers.items()
        if root is not None
        for name in ASSESS_FILES.values()
        if (path := root / ASSESS_DIRNAME / name).is_file()
    }


def clear_cache() -> None:
    """Forget every cached configuration. Used by the test suite."""
    _load_cached.cache_clear()
    _load_assess.cache_clear()


#: Header written above a configuration file entrascope maintains itself, so
#: that somebody opening it knows why it holds only a few keys.
WRITTEN_HEADER = (
    "# Written by entrascope. It holds only what you have changed; everything\n"
    "# else comes from the shipped defaults underneath it, so a release that\n"
    "# adds a setting is picked up without you doing anything.\n"
    "#\n"
    "# Editing this by hand is fine. Run entrascope config show to see the\n"
    "# result, and entrascope config path to see what is layered over what.\n"
)

#: Suffix for the copy kept when a file that somebody wrote is rewritten.
BACKUP_SUFFIX = ".bak"


def user_config_file(name: str, home: Path | None = None) -> Path:
    """Return where one file of an engineer's own configuration belongs."""
    return user_config_dir(home) / name


def write_user_config(
    name: str,
    overrides: Mapping[str, Any],
    home: Path | None = None,
) -> tuple[Path, Path | None]:
    """Merge some settings into an engineer's own configuration file.

    Returns the file written and the backup taken, if one was needed. Anything
    already in the file is kept, because a directory of somebody's own is a set
    of changes rather than a replacement and this adds to it.

    A file that carries comments is copied aside first. The comments do not
    survive being parsed and written back, and losing somebody's notes without
    saying so is worse than the extra file.
    """
    path = user_config_file(name, home)
    existing: dict[str, Any] = {}
    backup: Path | None = None
    if path.is_file():
        text = path.read_text(encoding="utf-8")
        existing = read_yaml(path)
        if any(line.lstrip().startswith("#") for line in text.splitlines()):
            backup = path.with_suffix(path.suffix + BACKUP_SUFFIX)
            backup.write_text(text, encoding="utf-8")
    merged = merge(existing, dict(overrides))
    path.parent.mkdir(parents=True, exist_ok=True)
    body = yaml.safe_dump(merged, sort_keys=False, default_flow_style=False)
    path.write_text(f"{WRITTEN_HEADER}\n{body}", encoding="utf-8")
    clear_cache()
    return path, backup
