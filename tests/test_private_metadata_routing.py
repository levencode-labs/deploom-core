from unittest import TestCase
from unittest.mock import Mock, patch

from dependency_live_roadmap_generator import LiveDataClient, RegistryInfrastructureError
from osv_offline import private_package
from workspace_registry_metadata import fetch_workspace_packuments


PUBLIC = "https://registry.npmjs.org"
MIRROR = "https://mirror.example.test/npm"
PACKAGE = "@company/synthetic"
SCOPES = "DEPLOOM_DRAFT_PRIVATE_SCOPES"


class PrivateMetadataRoutingTests(TestCase):
    def test_normalized_scope_never_reaches_public_dispatch(self):
        for configured in ("company", "@company", " Company ", "@Company", "other, company", "@other, @company"):
            with self.subTest(configured=configured), patch.dict("os.environ", {SCOPES: configured}, clear=True):
                client = LiveDataClient(PUBLIC, 1, 1, 0)
                with patch.object(client.session, "get") as request:
                    with self.assertRaisesRegex(RegistryInfrastructureError, "PRIVATE_METADATA_REGISTRY_UNAPPROVED"):
                        client.fetch_npm_metadata(PACKAGE)
                    request.assert_not_called()
                self.assertTrue(private_package("@COMPANY/synthetic", configured))
                self.assertFalse(private_package("@company-public/synthetic", configured))

    def test_workspace_discovered_identity_is_checked_again_at_metadata_dispatch(self):
        with patch.dict("os.environ", {SCOPES: "company"}, clear=True):
            client = LiveDataClient(PUBLIC, 1, 1, 0)
            with patch.object(client.session, "get") as request:
                with self.assertRaisesRegex(RegistryInfrastructureError, "PRIVATE_METADATA_REGISTRY_UNAPPROVED"):
                    fetch_workspace_packuments(client, [PACKAGE])
                request.assert_not_called()

    def test_bare_unscoped_name_remains_private(self):
        self.assertTrue(private_package("company", "COMPANY"))
        self.assertFalse(private_package("company", "@company"))

    def test_malformed_scopes_block_even_approved_mirror(self):
        env = {
            SCOPES: "other,@broken/package",
            "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
            "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": MIRROR,
        }
        with patch.dict("os.environ", env, clear=True):
            client = LiveDataClient(MIRROR, 1, 1, 0)
            with patch.object(client.session, "get") as request:
                with self.assertRaisesRegex(RegistryInfrastructureError, "PRIVATE_METADATA_REGISTRY_UNAPPROVED"):
                    client.fetch_npm_metadata(PACKAGE)
                request.assert_not_called()

    def test_approved_mirror_never_follows_redirect(self):
        env = {
            SCOPES: " Company ",
            "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
            "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": MIRROR,
        }
        with patch.dict("os.environ", env, clear=True):
            client = LiveDataClient(MIRROR, 1, 1, 0)
            redirect = Mock(status_code=302, headers={"Location": PUBLIC + "/@company%2Fsynthetic"},
                            history=[], url=MIRROR + "/@company%2Fsynthetic")
            with patch.object(client.session, "get", return_value=redirect) as request:
                with self.assertRaises(RegistryInfrastructureError):
                    client.fetch_npm_metadata(PACKAGE)
                request.assert_called_once()
                self.assertEqual(MIRROR + "/@company%2Fsynthetic", request.call_args.args[0])
                self.assertFalse(request.call_args.kwargs["allow_redirects"])
