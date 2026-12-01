import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from myt_machine.disclosure_artifacts import (
    AUTH,
    CONTEXTS,
    PURPOSE,
    REVOKE,
    SUITE,
    b64,
    digest,
    encoded,
    key_id,
    sign_statement,
    signed_content,
)
from myt_machine.disclosure_store import DisclosureStorageError, DisclosureStore
from myt_machine.errors import InputError
from myt_machine.identity import MachineIdentity
from myt_machine.payment_requests import unix_time


class DisclosureStoreValidationCacheTests(unittest.TestCase):
    """Store integrity checks without the Node BBS companion.

    Stored artifacts are signature-checked once per content digest; every
    transaction still recomputes row digests, so tampering must fail closed.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "state"
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)
        self.path = self.root / "verifier.db"
        self.evaluator = MachineIdentity.generate()
        self.store = DisclosureStore(self.path, capacity=100)

    def tearDown(self):
        self.tmp.cleanup()

    def authorization(self):
        public_key = b64(secrets.token_bytes(96))
        now = unix_time()
        return sign_statement(
            self.evaluator,
            AUTH,
            {
                "bbs_public_key": public_key,
                "bbs_key_id": key_id(public_key),
                "ciphersuite": SUITE,
                "network": "mainnet",
                "purpose": PURPOSE,
                "not_before": now,
                "expires_at": now + 3600,
            },
        )

    def revocation(self, authorization, *, signer=None, authorization_id=None):
        statement = authorization.as_dict()["statement"]
        return sign_statement(
            signer or self.evaluator,
            REVOKE,
            {
                "network": statement["network"],
                "issued_at": unix_time(),
                "authorization_id": authorization_id
                or authorization.as_dict()["id"],
                "bbs_key_id": statement["bbs_key_id"],
                "reason": "retired",
            },
        )

    def refresh(self, authorization, revocations=()):
        self.store.refresh_issuer(
            authorization,
            expected_evaluator=self.evaluator.machine_id,
            revocations=revocations,
        )

    def check(self, authorization, store=None):
        (store or self.store).check_issuer(
            authorization.as_dict(), self.evaluator.machine_id
        )

    def sql(self, statement, params=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(statement, params)

    def test_unrevoked_issuer_passes_repeatedly(self):
        auth = self.authorization()
        self.refresh(auth)
        for _ in range(3):
            self.check(auth)

    def test_revocation_enforced_with_warm_and_cold_cache(self):
        revoked, other = self.authorization(), self.authorization()
        self.refresh(other)
        self.check(other)
        self.refresh(revoked, [self.revocation(revoked)])
        with self.assertRaises(InputError):
            self.check(revoked)
        with self.assertRaises(InputError):
            self.check(revoked, DisclosureStore(self.path, capacity=100))
        self.check(other)

    def test_historic_revocation_for_renewed_authorization(self):
        auth = self.authorization()
        historic = self.revocation(
            auth, authorization_id="myt-bbs-authorization-v1:" + "ab" * 32
        )
        self.refresh(auth, [historic])
        with self.assertRaises(InputError):
            self.check(auth)

    def test_tampered_artifact_detected_after_cache_warmup(self):
        auth, other = self.authorization(), self.authorization()
        self.refresh(auth)
        self.refresh(other, [self.revocation(other)])
        self.check(auth)
        self.sql("UPDATE revocations SET artifact=x'00'")
        with self.assertRaises(DisclosureStorageError):
            self.check(auth)

    def test_tampered_digest_detected_after_cache_warmup(self):
        auth, other = self.authorization(), self.authorization()
        self.refresh(auth)
        self.refresh(other, [self.revocation(other)])
        self.check(auth)
        self.sql("UPDATE revocations SET digest='changed'")
        with self.assertRaises(DisclosureStorageError):
            self.check(auth)

    def test_consistently_replaced_forged_row_detected(self):
        auth, other = self.authorization(), self.authorization()
        self.refresh(auth)
        self.refresh(other, [self.revocation(other)])
        self.check(auth)
        # Well-formed revocation that names the trusted evaluator and has a
        # consistent ID and digest, but is signed by a different key.
        forged_value = dict(self.revocation(auth).as_dict())
        content = signed_content(forged_value)
        forged_value["id"] = "myt-bbs-revocation-v1:" + digest(content)
        forged_value["signature"] = (
            MachineIdentity.generate().sign(content, CONTEXTS[REVOKE]).signature
        )
        raw = encoded(forged_value)
        self.sql(
            "UPDATE revocations SET id=?, artifact=?, digest=?",
            (forged_value["id"], raw, digest(raw)),
        )
        with self.assertRaises(DisclosureStorageError):
            self.check(auth)

    def test_identifier_column_change_detected(self):
        auth = self.authorization()
        self.refresh(auth)
        self.check(auth)
        self.sql("UPDATE issuers SET id='myt-bbs-authorization-v1:' || ?", ("00" * 32,))
        with self.assertRaises(DisclosureStorageError):
            self.check(auth)

    def test_cache_tracks_current_rows_only(self):
        auth, other = self.authorization(), self.authorization()
        self.refresh(auth)
        self.refresh(
            other,
            [
                self.revocation(
                    other,
                    authorization_id="myt-bbs-authorization-v1:" + secrets.token_hex(32),
                )
                for _ in range(5)
            ],
        )
        self.check(auth)
        self.assertEqual(
            sum(1 for table, _ in self.store._checked if table == "revocations"), 5
        )
        self.sql("DELETE FROM revocations")
        self.check(auth)
        self.assertEqual(
            sum(1 for table, _ in self.store._checked if table == "revocations"), 0
        )


if __name__ == "__main__":
    unittest.main()
