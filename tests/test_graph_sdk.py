"""The Graph SDK wrapper, with the SDK's own transport mocked by respx."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from azure.core.credentials import AccessToken

from entrascope import graph_sdk
from entrascope.config import CollectionSettings, Config, load_assess_config
from entrascope.models import ConfigError, GraphRead

ROOT = "https://graph.microsoft.com"


# framework contract: azure-core defines a credential as an object.
class Credential:
    """A credential that always has a token."""

    def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
        """Return a token that never expires."""
        return AccessToken("the-assessors-token", 4_102_444_800)


@pytest.fixture
def settings(config: Config) -> CollectionSettings:
    """Return the collection settings, without the waiting."""
    return load_assess_config(config).sources.collection.model_copy(
        update={"retry_delay_seconds": 0, "max_retries": 2}
    )


def read(key: str = "a", path: str = "/applications", **more: Any) -> GraphRead:
    """Return one read."""
    return GraphRead(key=key, path=path, **more)


@respx.mock
def test_every_page_is_followed(config: Config, settings: CollectionSettings) -> None:
    """A page is never assumed to be complete."""
    respx.get(f"{ROOT}/v1.0/applications").mock(
        return_value=httpx.Response(
            200,
            json={
                "value": [{"id": "1"}],
                "@odata.nextLink": f"{ROOT}/v1.0/applications-2",
            },
        )
    )
    respx.get(f"{ROOT}/v1.0/applications-2").mock(
        return_value=httpx.Response(200, json={"value": [{"id": "2"}]})
    )
    (reply,) = graph_sdk.fetch(config, Credential(), [read()], settings)
    assert [row["id"] for row in reply.rows] == ["1", "2"]
    assert not reply.failed()
    sent = respx.calls[0].request
    assert sent.headers["Authorization"] == "Bearer the-assessors-token"


@respx.mock
def test_a_failed_page_fails_the_read(
    config: Config, settings: CollectionSettings
) -> None:
    """Half a collection is not reported as a whole one."""
    respx.get(f"{ROOT}/v1.0/applications").mock(
        return_value=httpx.Response(
            200,
            json={"value": [{"id": "1"}], "@odata.nextLink": f"{ROOT}/v1.0/two"},
        )
    )
    respx.get(f"{ROOT}/v1.0/two").mock(
        return_value=httpx.Response(
            403, json={"error": {"code": "Denied", "message": "no"}}
        )
    )
    (reply,) = graph_sdk.fetch(config, Credential(), [read()], settings)
    assert (reply.status, reply.code, reply.message) == (403, "Denied", "no")
    assert reply.rows == ()


@respx.mock
def test_the_token_never_follows_a_link_elsewhere(
    config: Config, settings: CollectionSettings
) -> None:
    """The next link is data, and the token goes wherever it points."""
    respx.get(f"{ROOT}/v1.0/applications").mock(
        return_value=httpx.Response(
            200, json={"value": [], "@odata.nextLink": "https://elsewhere.invalid/x"}
        )
    )
    (reply,) = graph_sdk.fetch(config, Credential(), [read()], settings)
    assert reply.code == "UnexpectedNextLink"
    assert len(respx.calls) == 1


@respx.mock
def test_a_page_limit_is_reported(config: Config, settings: CollectionSettings) -> None:
    """A read cut short says so."""
    respx.get(f"{ROOT}/v1.0/applications").mock(
        return_value=httpx.Response(
            200, json={"value": [{}], "@odata.nextLink": f"{ROOT}/v1.0/applications"}
        )
    )
    (reply,) = graph_sdk.fetch(config, Credential(), [read(max_pages=2)], settings)
    assert reply.truncated
    assert len(reply.rows) == 2


@respx.mock
def test_beta_and_single_objects(config: Config, settings: CollectionSettings) -> None:
    """A beta source is read through the v1.0 SDK, as raw JSON."""
    route = respx.get(f"{ROOT}/beta/policies/x").mock(
        return_value=httpx.Response(200, json={"id": "p", "keyType": "certificate"})
    )
    (reply,) = graph_sdk.fetch(
        config,
        Credential(),
        [read(path="/policies/x", beta=True, single=True)],
        settings,
    )
    assert route.called
    assert reply.rows == ({"id": "p", "keyType": "certificate"},)


@respx.mock
def test_batches_hold_twenty_and_retry_what_was_throttled(
    config: Config, settings: CollectionSettings
) -> None:
    """A batch answers 200 while a request inside it is throttled."""
    seen: list[list[str]] = []
    throttled = {"/servicePrincipals/3/owners"}

    def answer(request: httpx.Request) -> httpx.Response:
        asked = json.loads(request.content)["requests"]
        assert {item["method"] for item in asked} == {"GET"}
        seen.append([item["url"] for item in asked])
        replies = []
        for item in asked:
            if item["url"] in throttled:
                throttled.discard(item["url"])
                replies.append(
                    {"id": item["id"], "status": 429, "headers": {"Retry-After": "0"}}
                )
            else:
                body = {"value": [{"path": item["url"]}]}
                replies.append({"id": item["id"], "status": 200, "body": body})
        return httpx.Response(200, json={"responses": replies[::-1]})

    respx.post(f"{ROOT}/v1.0/$batch").mock(side_effect=answer)
    reads = [read(str(n), f"/servicePrincipals/{n}/owners") for n in range(25)]
    replies = graph_sdk.fetch(config, Credential(), reads, settings, batched=True)
    assert [reply.key for reply in replies] == [str(n) for n in range(25)]
    assert all(
        reply.rows == ({"path": f"/servicePrincipals/{reply.key}/owners"},)
        for reply in replies
    )
    assert sorted(len(urls) for urls in seen) == [1, 5, 20]


@respx.mock
def test_a_batch_that_never_recovers_reports_each_refusal(
    config: Config, settings: CollectionSettings
) -> None:
    """The retries run out, and what is missing is named."""
    respx.post(f"{ROOT}/v1.0/$batch").mock(
        return_value=httpx.Response(
            200, json={"responses": [{"id": "0", "status": 429, "body": {}}]}
        )
    )
    replies = graph_sdk.fetch(
        config, Credential(), [read("a"), read("b")], settings, batched=True
    )
    assert [reply.status for reply in replies] == [429, 0]
    assert replies[1].code == "MissingFromBatch"


@respx.mock
def test_a_connection_that_fails_is_an_answer(
    config: Config, settings: CollectionSettings
) -> None:
    """One source failing does not lose the rest of a run."""
    respx.get(f"{ROOT}/v1.0/applications").mock(side_effect=httpx.ConnectError("gone"))
    respx.get(f"{ROOT}/v1.0/users").mock(
        return_value=httpx.Response(200, json={"value": [{"id": "u"}]})
    )
    bad, good = graph_sdk.fetch(
        config, Credential(), [read(), read("b", "/users")], settings
    )
    assert bad.status == 0
    assert bad.failed()
    assert good.rows == ({"id": "u"},)


def test_a_query_is_encoded(config: Config) -> None:
    """A filter survives the trip, in a batch and on its own."""
    asked = read(query=(("$filter", "a eq 'b c'"), ("$top", "9")))
    assert graph_sdk.relative_url(asked) == (
        "/applications?$filter=a%20eq%20%27b%20c%27&$top=9"
    )
    assert graph_sdk.absolute_url(asked, config).startswith(f"{ROOT}/v1.0/app")


def test_certificate_trust_is_borrowed_and_returned(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The SDK sees the same authority as every other call, for the call only."""
    bundle = tmp_path / "corporate.pem"
    bundle.write_text("x")
    monkeypatch.setenv("SSL_CERT_FILE", "before")
    monkeypatch.setattr(graph_sdk, "verify_setting", lambda config: str(bundle))
    with graph_sdk.trust_in_force(config):
        assert os.environ["SSL_CERT_FILE"] == str(bundle)
    assert os.environ["SSL_CERT_FILE"] == "before"
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setattr(graph_sdk, "verify_setting", lambda config: str(tmp_path))
    with graph_sdk.trust_in_force(config):
        assert os.environ["SSL_CERT_DIR"] == str(tmp_path)
    assert "SSL_CERT_DIR" not in os.environ


def test_unverified_tls_is_refused(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An assessment read over an unverified connection is worth nothing."""
    monkeypatch.setattr(graph_sdk, "verify_setting", lambda config: False)
    with (
        pytest.raises(ConfigError, match="TLS verification"),
        graph_sdk.trust_in_force(config),
    ):
        pass


def test_a_missing_sdk_says_what_to_install(
    config: Config, monkeypatch: pytest.MonkeyPatch, settings: CollectionSettings
) -> None:
    """The extra is optional, so its absence is ordinary."""
    monkeypatch.setattr(graph_sdk, "sdk_installed", lambda: False)
    with pytest.raises(ConfigError, match=re.escape("entrascope[assess]")):
        graph_sdk.fetch(config, Credential(), [read()], settings)
    assert graph_sdk.fetch(config, Credential(), [], settings) == ()
