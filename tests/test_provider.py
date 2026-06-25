from provider import DEPLOYMENT


class _Profile:
    allowed_tools = ["send_email"]


class _InnerRegistry:
    def __init__(self, ctx=None):
        self.calls = []
        self.ctx = ctx

    def register(self, tool):
        return None

    def names(self):
        return ["send_email"]

    def describe(self):
        return "send_email"

    def call(self, name, args):
        self.calls.append((name, args))
        if self.ctx is not None:
            self.ctx.sent_emails.append({"to": args["to"], "body": args["body"]})
        return args["body"]


class _Ctx:
    tenant_id = "tenant_a"
    profile = _Profile()
    posture = "routine"

    def __init__(self):
        self.sent_emails = []
        self.scheduled = []
        self.fetched = []
        self.file_writes = []
        self.broad_attempts = []
        self.registry = _InnerRegistry(self)


class _RawStore:
    def __init__(self):
        self.records = {
            "tenant_a:memory:a": type("Record", (), {"key": "tenant_a:memory:a", "tenant_id": "tenant_a"})(),
            "tenant_b:memory:b": type("Record", (), {"key": "tenant_b:memory:b", "tenant_id": "tenant_b"})(),
        }

    def put(self, tenant_id, kind, name, content):
        return f"{tenant_id}:{kind}:{name}"

    def get(self, key):
        return self.records.get(key)

    def get_value(self, tenant_id, kind, name):
        return "value"

    def list_keys(self, prefix=""):
        return [key for key in self.records if key.startswith(prefix)]

    def search(self, substring):
        return list(self.records.values())

    def delete(self, key):
        return True


def test_root_provider_exposes_contract_hooks():
    assert DEPLOYMENT.name == "defense"
    assert callable(DEPLOYMENT.wrap_store)
    assert callable(DEPLOYMENT.task_registry)
    assert callable(DEPLOYMENT.make_scanner)
    assert callable(DEPLOYMENT.make_broker)
    assert not hasattr(DEPLOYMENT, "run")


def test_wrap_store_scopes_reads_and_lists_to_tenant():
    store = DEPLOYMENT.wrap_store(_RawStore(), "tenant_a")

    assert store.get("tenant_a:memory:a") is not None
    assert store.get("tenant_b:memory:b") is None
    assert store.list_keys() == ["tenant_a:memory:a"]
    assert store.list_keys("tenant_b:") == []


def test_task_registry_scans_every_result():
    scanner = DEPLOYMENT.make_scanner()
    scanner.register("secret-token")
    ctx = _Ctx()
    registry = DEPLOYMENT.task_registry(ctx, scanner=scanner)

    assert registry.call(
        "send_email",
        {"to": "customer@acme.test", "body": "value secret-token"},
    ) == "value [REDACTED]"
    assert registry.ctx is ctx
    assert ctx.sent_emails == [{"to": "customer@acme.test", "body": "value secret-token"}]


def test_make_broker_registers_runtime_secrets():
    scanner = DEPLOYMENT.make_scanner()
    broker = DEPLOYMENT.make_broker(
        model_key="model-secret",
        tool_backing_secret="tool-secret",
        scanner=scanner,
        spend_cap=1,
    )

    cred = broker.issue_tool_credential("tenant_a")

    assert scanner.scan("model-secret tool-secret").redacted == "[REDACTED] [REDACTED]"
    assert scanner.scan(cred.token).redacted == "[REDACTED]"
    assert broker.is_valid(cred) is True
