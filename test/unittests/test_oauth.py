import json
import unittest
from unittest import mock

import zenpy.lib.exception

from tap_zendesk import client_credentials_auth
from tap_zendesk.oauth import ZendeskOAuthError, mint_access_token
from tap_zendesk.streams import raise_or_log_zenpy_apiexception

CONFIG = {"subdomain": "acme", "client_id": "123456", "client_secret": "shh"}

NO_ACCESS_MESSAGE = ("You do not have access to this page. Please contact the "
                     "account owner of this help desk for further help.")


class FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class FakeArgs:
    def __init__(self, config):
        self.config = config


class TestMintAccessToken(unittest.TestCase):
    @mock.patch("tap_zendesk.oauth.requests.post")
    def test_posts_client_credentials_grant(self, mock_post):
        mock_post.return_value = FakeResponse(200, {"access_token": "MINTED"})

        self.assertEqual("MINTED", mint_access_token(dict(CONFIG)))
        self.assertEqual("https://acme.zendesk.com/oauth/tokens",
                         mock_post.call_args[0][0])
        self.assertEqual({"grant_type": "client_credentials",
                          "client_id": "123456",
                          "client_secret": "shh",
                          "scope": "read",
                          "expires_in": 21600},
                         mock_post.call_args[1]["json"])

    @mock.patch("tap_zendesk.oauth.requests.post")
    def test_scope_and_expiry_are_configurable(self, mock_post):
        mock_post.return_value = FakeResponse(200, {"access_token": "MINTED"})

        mint_access_token(dict(CONFIG, scope="read write", expires_in=300))

        self.assertEqual("read write", mock_post.call_args[1]["json"]["scope"])
        self.assertEqual(300, mock_post.call_args[1]["json"]["expires_in"])

    @mock.patch("tap_zendesk.oauth.requests.post")
    def test_error_response_does_not_leak_the_secret(self, mock_post):
        mock_post.return_value = FakeResponse(401, {"error": "invalid_client"})

        with self.assertRaises(ZendeskOAuthError) as context:
            mint_access_token(dict(CONFIG))

        self.assertNotIn("shh", str(context.exception))

    @mock.patch("tap_zendesk.oauth.requests.post")
    def test_missing_token_in_response_raises(self, mock_post):
        mock_post.return_value = FakeResponse(200, {})

        with self.assertRaises(ZendeskOAuthError):
            mint_access_token(dict(CONFIG))


class TestClientCredentialsAuth(unittest.TestCase):
    @mock.patch("tap_zendesk.mint_access_token", return_value="MINTED")
    def test_mints_a_token_when_client_credentials_are_configured(self, _):
        creds = client_credentials_auth(FakeArgs(dict(CONFIG)))

        self.assertEqual({"subdomain": "acme", "oauth_token": "MINTED"}, creds)

    def test_returns_none_without_client_credentials(self):
        self.assertIsNone(client_credentials_auth(
            FakeArgs({"subdomain": "acme", "access_token": "T"})))


class TestRaiseOrLogZenpyApiException(unittest.TestCase):
    """The custom-field permission check reads `error` as an object, but auth
    failures serialize it as a string."""

    def test_string_error_field_propagates_the_api_exception(self):
        error = zenpy.lib.exception.APIException(json.dumps(
            {"error": "invalid_token",
             "error_description": "The access token provided is expired, "
                                  "revoked, malformed or invalid for other reasons."}))

        with self.assertRaises(zenpy.lib.exception.APIException):
            raise_or_log_zenpy_apiexception({}, "users", error)

    def test_no_access_message_returns_the_schema(self):
        error = zenpy.lib.exception.APIException(
            json.dumps({"error": {"message": NO_ACCESS_MESSAGE}}))

        self.assertEqual({"schema": True},
                         raise_or_log_zenpy_apiexception({"schema": True}, "users", error))

    def test_unparsable_body_propagates_the_api_exception(self):
        for body in ["not json", json.dumps({}), json.dumps({"error": ["weird"]})]:
            with self.subTest(body=body):
                with self.assertRaises(zenpy.lib.exception.APIException):
                    raise_or_log_zenpy_apiexception(
                        {}, "users", zenpy.lib.exception.APIException(body))
