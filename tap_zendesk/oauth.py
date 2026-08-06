"""
Mints an OAuth access token with the client_credentials grant.

Zendesk applies a default expiration to access tokens issued by any client
created on or after 2026-04-30, and to any client with token expiration turned
on, so a static `access_token` in the config eventually stops working. The
client_credentials grant returns no refresh token, so nothing needs to be
persisted between runs: mint at startup, discard on exit.

https://developer.zendesk.com/api-reference/ticketing/oauth/grant_type_tokens/
"""

import requests
import singer

LOGGER = singer.get_logger()

TOKEN_URL = "https://{subdomain}.zendesk.com/oauth/tokens"

DEFAULT_SCOPE = "read"
# Long enough to outlive a sync, short enough that minted tokens age out
# quickly rather than accumulating on the client.
DEFAULT_EXPIRES_IN = 6 * 60 * 60
REQUEST_TIMEOUT = 60


class ZendeskOAuthError(Exception):
    pass


def mint_access_token(config):
    """Exchange the OAuth client's credentials for an access token."""
    payload = {
        "grant_type": "client_credentials",
        "client_id": config["client_id"],
        "client_secret": config["client_secret"],
        "scope": config.get("scope", DEFAULT_SCOPE),
        "expires_in": config.get("expires_in", DEFAULT_EXPIRES_IN),
    }

    response = requests.post(
        TOKEN_URL.format(subdomain=config["subdomain"]),
        json=payload,
        timeout=REQUEST_TIMEOUT,
    )

    # The response body echoes the credentials on some error paths, so report
    # the status only.
    if response.status_code != 200:
        raise ZendeskOAuthError(
            "Failed to mint an access token with the client_credentials grant "
            "(HTTP {}). The grant is restricted to confidential OAuth clients: "
            "check that client_id and client_secret are correct and that the "
            "client kind is not public.".format(response.status_code)
        )

    access_token = response.json().get("access_token")
    if not access_token:
        raise ZendeskOAuthError("Token endpoint returned no access_token.")

    LOGGER.info("Minted an OAuth access token valid for %s seconds.",
                payload["expires_in"])
    return access_token
