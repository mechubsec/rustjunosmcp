"""Tests for probe_platform's reply classification (no device needed)."""

import probe_platform


class FakeSession:
    """Returns one canned reply per call."""

    def __init__(self, reply):
        self.reply = reply

    def call(self, body):
        return self.reply

    def close(self):
        pass


def error_reply(message, severity="error"):
    return (
        "<rpc-reply><rpc-error><error-tag>operation-failed</error-tag>"
        f"<error-severity>{severity}</error-severity><error-message>{message}</error-message>"
        "</rpc-error></rpc-reply>"
    )


def classify(reply):
    return probe_platform.classify(FakeSession(reply), "<get-x/>")[0]


def test_classify_statuses():
    assert classify('<rpc-reply xmlns="x"><system-storage-information/></rpc-reply>') == "supported"
    assert classify('<rpc-reply xmlns="x">\n</rpc-reply>') == "empty"
    assert classify("<rpc-reply><ok/></rpc-reply>") == "empty"
    assert classify(error_reply("syntax error, expecting &lt;command&gt;")) == "refused"
    assert classify(error_reply("command is not valid on the csrx")) == "refused"
    assert classify(error_reply("missing mandatory argument: start")) == "needs_args"
    assert classify(error_reply("the security-log subsystem is not running")) == "error"


def test_warnings_are_not_errors_and_messages_are_unescaped():
    assert classify(error_reply("something minor", severity="warning")) == "supported"
    assert probe_platform.errors(error_reply("expecting &lt;command&gt;")) == ["expecting <command> operation-failed"]


def test_first_rpc_skips_the_wrapper():
    assert probe_platform.first_rpc("<rpc><get-interface-information><interface-name>terse</interface-name>") == "get-interface-information"
