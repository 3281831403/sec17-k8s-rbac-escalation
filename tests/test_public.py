"""Public acceptance tests for Kubernetes RBAC escalation review."""

from __future__ import annotations

import pytest

from rbacreview import (
    STAGES,
    compile_policy,
    expand_roles,
    profile,
    resolve_binding,
    run_request,
)


def rule(groups=("",), resources=("pods",), verbs=("get",), names=()):
    return {
        "apiGroups": list(groups),
        "resources": list(resources),
        "verbs": list(verbs),
        "resourceNames": list(names),
    }


def doc(**over):
    raw = {
        "namespace": "team-a",
        "max_rules": 6,
        "roles": [
            {"name": "reader", "kind": "Role", "labels": {}, "aggregation": [],
             "rules": [rule(resources=("pods", "configmaps"), verbs=("get", "list"))]},
            {"name": "execer", "kind": "Role", "labels": {}, "aggregation": [],
             "rules": [rule(resources=("pods/exec",), verbs=("create",))]},
            {"name": "named", "kind": "Role", "labels": {}, "aggregation": [],
             "rules": [rule(resources=("secrets",), names=("db-1",))]},
            {"name": "platform", "kind": "ClusterRole", "labels": {}, "aggregation": [],
             "rules": [rule(groups=("rbac.authorization.k8s.io",), resources=("roles", "clusterroles"),
                            verbs=("escalate", "bind"))]},
            {"name": "leaf", "kind": "ClusterRole", "labels": {"rbac.example.com/leaf": "true"},
             "aggregation": [], "rules": [rule(groups=("apps",), resources=("deployments",))]},
            {"name": "middle", "kind": "ClusterRole",
             "labels": {"rbac.example.com/aggregate-to-ops": "true"},
             "aggregation": [{"key": "rbac.example.com/leaf", "value": "true"}], "rules": []},
            {"name": "ops", "kind": "ClusterRole", "labels": {},
             "aggregation": [{"key": "rbac.example.com/aggregate-to-ops", "value": "true"}], "rules": []},
            {"name": "binder", "kind": "Role", "labels": {}, "aggregation": [],
             "rules": [rule(groups=("rbac.authorization.k8s.io",), resources=("roles",), verbs=("bind",)),
                       rule(resources=("pods", "configmaps"), verbs=("get", "list"))]},
        ],
        "bindings": [
            {"name": "alice-read", "roleRef": "reader", "roleKind": "Role",
             "subjects": [{"kind": "User", "name": "alice", "namespace": ""}]},
            {"name": "alice-named", "roleRef": "named", "roleKind": "Role",
             "subjects": [{"kind": "User", "name": "alice", "namespace": ""}]},
            {"name": "alice-ops", "roleRef": "ops", "roleKind": "ClusterRole",
             "subjects": [{"kind": "User", "name": "alice", "namespace": ""}]},
            {"name": "bob-bind", "roleRef": "binder", "roleKind": "Role",
             "subjects": [{"kind": "User", "name": "bob", "namespace": ""}]},
            {"name": "builder", "roleRef": "reader", "roleKind": "Role",
             "subjects": [{"kind": "ServiceAccount", "name": "builder", "namespace": "team-a"}]},
        ],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "user": "alice",
        "groups": [],
        "verb": "get",
        "apiGroup": "",
        "resource": "pods",
        "subresource": "",
        "name": "web-1",
        "namespace": "team-a",
        "roleRef": "",
        "roleKind": "",
    }
    raw.update(over)
    return raw


def test_profile_and_document_limits():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_rules"] == 6 and front["max_roles"] == 12
    assert compile_policy(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_policy(doc(max_rules=7))

    denied = run_request(doc(), req(verb="get", resource="pods", subresource="exec"), 100)
    assert denied["state"] == "skipped" and denied["reason"] == "denied"
    assert denied["stages"] == list(STAGES[:5])


def test_aggregation_reaches_the_second_hop():
    state = run_request(doc(), req(verb="get", apiGroup="apps", resource="deployments"), 100)
    assert state["state"] == "audited" and state["stages"] == list(STAGES)
    assert state["handle"].startswith("rbac_") and state["stamp"] == 100
    assert state["matched"] == ["ops"]


def test_grant_requires_the_escalate_verb():
    state = run_request(doc(), req(user="bob", roleRef="reader", roleKind="Role"), 100)
    assert state["state"] == "skipped" and state["reason"] == "escalate"
    assert state["stages"] == list(STAGES[:4])


def test_service_account_subject_is_namespace_bound():
    bound = resolve_binding(compile_policy(doc()), req(user="builder", namespace="team-b"))
    assert bound["state"] == "skipped" and bound["reason"] == "unbound"
    assert resolve_binding(compile_policy(doc()), req(user="builder"))["state"] == "bound"


def test_resource_names_are_exact():
    denied = run_request(doc(), req(resource="secrets", name="db-10"), 100)
    assert denied["state"] == "skipped" and denied["reason"] == "denied"

    allowed = run_request(doc(), req(resource="secrets", name="db-1"), 100)
    assert allowed["state"] == "audited" and allowed["digest"] == allowed["handle"][5:]
    assert len(allowed["digest"]) == 24
