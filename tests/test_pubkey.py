"""Public-key signature tests: the watched machine can check the baseline but never forge one."""

import hashlib
import hmac
import json
import os

import pytest

from fim import cli
from fim.baseline import BaselineError, _canonical, build, load_verified

pubkey = pytest.importorskip("fim.pubkey")
if not pubkey.available():
    pytest.skip("cryptography not installed", allow_module_level=True)

POSIX = os.name == "posix"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """A 'trusted' folder with the key pair and a 'server' folder with the site and only the public key."""
    trusted, server = tmp_path / "trusted", tmp_path / "server"
    site = server / "site"
    site.mkdir(parents=True)
    trusted.mkdir()
    (site / "index.html").write_bytes(b"hi\n")
    (site / "app.conf").write_bytes(b"debug=false\n")
    monkeypatch.setenv("FIM_KEY_FILE", str(server / "hmac-key"))     # a secret key an attacker could also use
    for var in ("FIM_SIGNING_KEY_FILE", "FIM_PUBLIC_KEY_FILE", "FIM_SIGNING_PASSPHRASE"):
        monkeypatch.delenv(var, raising=False)
    priv, pub = trusted / "signing.key", server / "signing.pub"
    assert cli.main(["keygen", "--private", str(priv), "--public", str(pub)]) == 0
    return {"site": site, "priv": priv, "pub": pub, "baseline": server / "baseline.json", "server": server,
            "trusted": trusted}


def init_signed(s):
    assert cli.main(["init", str(s["site"]), "-b", str(s["baseline"]), "--sign-with", str(s["priv"])]) == 0


def check(s, *extra):
    return cli.main(["check", "-b", str(s["baseline"]), "--verify-with", str(s["pub"]), *extra])


# -- keys -------------------------------------------------------------------------------

def test_keygen_files(setup):
    pub_text = setup["pub"].read_text()
    assert pub_text.startswith(pubkey.PUB_PREFIX) and len(pub_text.strip()) == len(pubkey.PUB_PREFIX) + 64
    assert b"PRIVATE KEY" in setup["priv"].read_bytes()
    if POSIX:
        assert (setup["priv"].stat().st_mode & 0o777) == 0o600


def test_keygen_never_overwrites(setup, capsys):
    before = setup["priv"].read_bytes()
    assert cli.main(["keygen", "--private", str(setup["priv"]), "--public", str(setup["pub"])]) == 2
    assert setup["priv"].read_bytes() == before and "refusing" in capsys.readouterr().out


def test_passphrase_protected_key(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_SIGNING_PASSPHRASE", "correct horse")
    priv, pub = tmp_path / "k", tmp_path / "k.pub"
    pubkey.generate(priv, pub, b"correct horse")
    assert b"ENCRYPTED" in priv.read_bytes()
    pubkey.Ed25519Signer(priv, b"correct horse")
    with pytest.raises(pubkey.PublicKeyError):
        pubkey.Ed25519Signer(priv, b"wrong")
    with pytest.raises(pubkey.PublicKeyError, match="FIM_SIGNING_PASSPHRASE"):
        pubkey.Ed25519Signer(priv, None)


def test_bad_public_key_files(tmp_path):
    (tmp_path / "a.pub").write_text("not a key")
    with pytest.raises(pubkey.PublicKeyError):
        pubkey.Ed25519Verifier.from_file(tmp_path / "a.pub")
    with pytest.raises(pubkey.PublicKeyError):
        pubkey.Ed25519Verifier.from_file(tmp_path / "missing.pub")


# -- signing and verifying --------------------------------------------------------------

def test_sign_and_check_with_only_the_public_key(setup):
    init_signed(setup)
    assert json.loads(setup["baseline"].read_text())["signature"]["alg"] == "Ed25519"
    assert check(setup) == 0
    (setup["site"] / "shell.php").write_bytes(b"<?php ?>")
    assert check(setup) == 1


def test_wrong_public_key_is_rejected(setup, tmp_path, capsys):
    init_signed(setup)
    pubkey.generate(tmp_path / "other.key", tmp_path / "other.pub")
    assert cli.main(["check", "-b", str(setup["baseline"]), "--verify-with", str(tmp_path / "other.pub")]) == 2
    assert "TAMPER" in capsys.readouterr().out


def test_forged_signature_is_rejected(setup, capsys):
    init_signed(setup)
    data = json.loads(setup["baseline"].read_text())
    data["files"]["shell.php"] = {"type": "file", "sha256": "0" * 64}
    data["signature"]["value"] = "00" * 64
    setup["baseline"].write_text(json.dumps(data))
    assert check(setup) == 2


def test_algorithm_confusion_attack_fails(setup, capsys):
    """The attacker controls the server: they re-sign the baseline with a secret key they made up
    and relabel it as HMAC. The method comes from the key the admin provides, so it's refused."""
    init_signed(setup)
    data = json.loads(setup["baseline"].read_text())
    data["files"]["shell.php"] = {"type": "file", "sha256": hashlib.sha256(b"evil").hexdigest()}
    body = {k: v for k, v in data.items() if k != "signature"}
    attacker_key = b"A" * 32
    data["signature"] = {"alg": "HMAC-SHA256", "value": hmac.new(attacker_key, _canonical(body), hashlib.sha256).hexdigest()}
    setup["baseline"].write_text(json.dumps(data))
    (setup["server"] / "attacker.key").write_text(attacker_key.hex())
    assert check(setup) == 2
    assert check(setup, "--key", str(setup["server"] / "attacker.key")) == 2   # --verify-with still wins
    assert "switches method" in capsys.readouterr().out


def test_reverse_confusion_hmac_baseline_with_ed25519_label(tmp_path):
    key = b"k" * 32
    data = build(tmp_path, {}, [], key)
    data["signature"]["alg"] = "Ed25519"
    path = tmp_path / "b.json"
    path.write_text(json.dumps(data))
    with pytest.raises(BaselineError):
        load_verified(path, key)


def test_check_without_public_key_explains(setup, capsys):
    init_signed(setup)
    assert cli.main(["check", "-b", str(setup["baseline"])]) == 2
    assert "--verify-with" in capsys.readouterr().out


def test_public_key_from_environment(setup, monkeypatch):
    init_signed(setup)
    monkeypatch.setenv("FIM_PUBLIC_KEY_FILE", str(setup["pub"]))
    assert cli.main(["check", "-b", str(setup["baseline"])]) == 0


def test_signing_key_inside_watched_folder_is_refused(setup, capsys):
    inside = setup["site"] / "signing.key"
    inside.write_bytes(setup["priv"].read_bytes())
    assert cli.main(["init", str(setup["site"]), "-b", str(setup["baseline"]), "--sign-with", str(inside)]) == 2


# -- the server can't approve changes ---------------------------------------------------

def test_server_cannot_update_with_only_the_public_key(setup, capsys):
    init_signed(setup)
    (setup["site"] / "shell.php").write_bytes(b"<?php ?>")
    assert cli.main(["update", "-b", str(setup["baseline"]), "--verify-with", str(setup["pub"]), "--yes"]) == 2
    assert "only has the public half" in capsys.readouterr().out
    assert check(setup) == 1                                   # still reported


def test_update_with_the_private_key(setup):
    init_signed(setup)
    (setup["site"] / "new.txt").write_bytes(b"ok")
    assert cli.main(["update", "-b", str(setup["baseline"]), "--sign-with", str(setup["priv"]), "--yes"]) == 0
    assert check(setup) == 0


# -- propose on the server, sign on the trusted machine ----------------------------------

def test_propose_and_sign_workflow(setup, monkeypatch, capsys):
    proposal = setup["server"] / "proposal.json"
    assert cli.main(["init", str(setup["site"]), "-b", str(setup["baseline"]), "--propose", str(proposal)]) == 0
    assert not setup["baseline"].exists()                     # nothing trusted yet
    signed = setup["trusted"] / "baseline.json"
    assert cli.main(["sign", str(proposal), "--sign-with", str(setup["priv"]), "-o", str(signed), "--yes"]) == 0
    setup["baseline"].write_bytes(signed.read_bytes())
    assert check(setup) == 0


def test_update_propose_does_not_ask_for_confirmation(setup, monkeypatch):
    # Regression test: a proposal approves nothing, so it must not wait for a 'yes'
    init_signed(setup)
    (setup["site"] / "new.txt").write_bytes(b"ok")

    def no_input(prompt=""):
        raise AssertionError("update --propose must not prompt")
    monkeypatch.setattr("builtins.input", no_input)
    proposal = setup["server"] / "update.json"
    assert cli.main(["update", "-b", str(setup["baseline"]), "--verify-with", str(setup["pub"]),
                     "--propose", str(proposal)]) == 0
    assert proposal.exists()


def test_sign_shows_exactly_what_is_approved(setup, monkeypatch, capsys):
    init_signed(setup)
    (setup["site"] / "shell.php").write_bytes(b"<?php system($_GET['c']); ?>")
    proposal = setup["server"] / "update.json"
    cli.main(["update", "-b", str(setup["baseline"]), "--verify-with", str(setup["pub"]), "--propose", str(proposal)])
    capsys.readouterr()
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    out_path = setup["trusted"] / "new-baseline.json"
    assert cli.main(["sign", str(proposal), "--sign-with", str(setup["priv"]), "--against", str(setup["baseline"]),
                     "-o", str(out_path)]) == 1
    out = capsys.readouterr().out
    assert "ADDED         shell.php" in out and "Not signed" in out
    assert not out_path.exists()


def test_sign_warns_when_proposal_widens_ignore_list(setup, capsys):
    init_signed(setup)
    proposal = setup["server"] / "update.json"
    data = json.loads(setup["baseline"].read_text())
    body = {k: v for k, v in data.items() if k != "signature"}
    body["ignore"] = ["*"]                                     # the attacker's proposal: ignore everything
    proposal.write_text(json.dumps({"format": "fim-proposal/1", "baseline": body}))
    capsys.readouterr()
    cli.main(["sign", str(proposal), "--sign-with", str(setup["priv"]), "--against", str(setup["baseline"]),
              "-o", str(setup["trusted"] / "x.json"), "--yes"])
    assert "WARNING: the proposal changes 'ignore'" in capsys.readouterr().out


def test_sign_refuses_unverifiable_current_baseline(setup, capsys):
    init_signed(setup)
    data = json.loads(setup["baseline"].read_text())
    data["files"]["index.html"]["sha256"] = "0" * 64
    setup["baseline"].write_text(json.dumps(data))
    proposal = setup["server"] / "p.json"
    cli.main(["init", str(setup["site"]), "-b", str(setup["baseline"]), "--propose", str(proposal)])
    assert cli.main(["sign", str(proposal), "--sign-with", str(setup["priv"]), "--against", str(setup["baseline"]),
                     "-o", str(setup["trusted"] / "x.json"), "--yes"]) == 2


@pytest.mark.parametrize("content", ['{"format": "nope"}', '[1, 2]', '{"format": "fim-proposal/1", "baseline": {"format": "fim-baseline/1", "files": {"a": 5}, "root": "/", "ignore": []}}'])
def test_sign_rejects_malformed_proposals(setup, content, capsys):
    bad = setup["server"] / "bad.json"
    bad.write_text(content)
    assert cli.main(["sign", str(bad), "--sign-with", str(setup["priv"]), "-o", str(setup["trusted"] / "x.json"), "--yes"]) == 2


def test_watch_guard_uses_public_key(setup):
    from fim.watch import BaselineGuard
    init_signed(setup)
    verifier = pubkey.Ed25519Verifier.from_file(setup["pub"])
    events = []
    guard = BaselineGuard(setup["baseline"], lambda: load_verified(setup["baseline"], verifier))
    data = json.loads(setup["baseline"].read_text())
    data["files"].pop("index.html")
    setup["baseline"].write_text(json.dumps(data, indent=1))
    guard.poll(events.append)
    assert [e.kind for e in events] == ["tamper"]
