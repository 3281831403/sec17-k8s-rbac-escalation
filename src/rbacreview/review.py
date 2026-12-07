"""Kubernetes RBAC escalation review over six ordered stages.

A subject is resolved to bindings, the bound roles are expanded through the
aggregation selectors, the grant itself must be covered by the actor's own
permissions, the request is authorized, and only an allowed request yields an
audit handle.  A Role only speaks for its own namespace and a grant that
exceeds the actor's own rights stops before authorization.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid rbac request"
STAGES = ("policy", "binding", "aggregate", "escalate", "authorize", "audit")
MAX_ROLES = 12
MAX_BINDINGS = 12
MAX_RULES = 6
MAX_GROUPS = 4
DNS = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}$")
VERB = re.compile(r"^(\*|[a-z][a-z0-9*]{0,15})$")
API = re.compile(r"^(\*|[a-z0-9][a-z0-9.-]*)?$")
RESOURCE = re.compile(r"^(\*|[a-z][a-z0-9./*-]*)$")
SUB = re.compile(r"^([a-z][a-z0-9-]*)?$")
NAME = re.compile(r"^([a-z0-9]([-a-z0-9.]*[a-z0-9])?)?$")
LABELKEY = re.compile(r"^[a-z0-9][a-z0-9./-]{0,62}$")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def _rule(raw, limit):
    body = _exact(raw, ("apiGroups", "resources", "verbs", "resourceNames"))
    groups = []
    for item in _items(body["apiGroups"], 1, 3):
        if not isinstance(item, str) or API.match(item) is None or item in groups:
            _fail()
        groups.append(item)
    resources = []
    for item in _items(body["resources"], 1, 4):
        if not isinstance(item, str) or RESOURCE.match(item) is None or item in resources:
            _fail()
        resources.append(item)
    verbs = []
    for item in _items(body["verbs"], 1, 8):
        if not isinstance(item, str) or VERB.match(item) is None or item in verbs:
            _fail()
        verbs.append(item)
    names = []
    for item in _items(body["resourceNames"], 0, 4):
        if not isinstance(item, str) or not item or NAME.match(item) is None or item in names:
            _fail()
        names.append(item)
    return {
        "apiGroups": groups,
        "resources": resources,
        "verbs": verbs,
        "resourceNames": names,
    }


def profile():
    """Report the stage order and the numeric bounds of the review."""
    return {
        "stages": list(STAGES),
        "max_roles": MAX_ROLES,
        "max_bindings": MAX_BINDINGS,
        "max_rules": MAX_RULES,
        "max_groups": MAX_GROUPS,
    }


def compile_policy(document):
    """Validate the namespace, roles and bindings and freeze them."""
    raw = _exact(document, ("namespace", "roles", "bindings", "max_rules"))
    namespace = _text(raw["namespace"], 63)
    if DNS.match(namespace) is None:
        _fail()
    limit = _int(raw["max_rules"], 1, MAX_RULES)
    roles = []
    for item in _items(raw["roles"], 1, MAX_ROLES):
        entry = _exact(item, ("name", "kind", "labels", "rules", "aggregation"))
        name = _text(entry["name"], 63)
        if DNS.match(name) is None:
            _fail()
        if entry["kind"] not in ("Role", "ClusterRole"):
            _fail()
        if any(seen["name"] == name and seen["kind"] == entry["kind"] for seen in roles):
            _fail()
        if not isinstance(entry["labels"], dict) or len(entry["labels"]) > 4:
            _fail()
        labels = {}
        for key, value in entry["labels"].items():
            if not isinstance(key, str) or LABELKEY.match(key) is None:
                _fail()
            if value not in ("true", "false"):
                _fail()
            labels[key] = value
        rules = [_rule(rule, limit) for rule in _items(entry["rules"], 0, limit)]
        aggregation = []
        for selector in _items(entry["aggregation"], 0, 3):
            body = _exact(selector, ("key", "value"))
            key = _text(body["key"], 63)
            if LABELKEY.match(key) is None or body["value"] not in ("true", "false"):
                _fail()
            aggregation.append({"key": key, "value": body["value"]})
        if not rules and not aggregation:
            _fail()
        roles.append(
            {
                "name": name,
                "kind": entry["kind"],
                "labels": labels,
                "rules": rules,
                "aggregation": aggregation,
            }
        )
    bindings = []
    for item in _items(raw["bindings"], 1, MAX_BINDINGS):
        entry = _exact(item, ("name", "roleRef", "roleKind", "subjects"))
        name = _text(entry["name"], 63)
        if DNS.match(name) is None or any(seen["name"] == name for seen in bindings):
            _fail()
        ref = _text(entry["roleRef"], 63)
        if DNS.match(ref) is None or entry["roleKind"] not in ("Role", "ClusterRole"):
            _fail()
        if not any(role["kind"] == entry["roleKind"] and role["name"] == ref for role in roles):
            _fail()
        subjects = []
        for sub_raw in _items(entry["subjects"], 1, 4):
            sub = _exact(sub_raw, ("kind", "name", "namespace"))
            if sub["kind"] not in ("User", "Group", "ServiceAccount"):
                _fail()
            who = _text(sub["name"], 64)
            if USER.match(who) is None:
                _fail()
            space = _text(sub["namespace"], 63, 0)
            if sub["kind"] == "ServiceAccount":
                # A service account subject must carry the document namespace.
                if not space or DNS.match(space) is None or space != namespace:
                    _fail()
            elif space:
                _fail()
            subjects.append({"kind": sub["kind"], "name": who, "namespace": space})
        bindings.append(
            {
                "name": name,
                "roleRef": ref,
                "roleKind": entry["roleKind"],
                "subjects": subjects,
            }
        )
    if not len(bindings) or not len(roles):
        _fail()
    return {
        "state": "configured",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "namespace": namespace,
        "max_rules": limit,
        "roles": roles,
        "bindings": bindings,
    }


def _request(raw):
    body = _exact(
        raw,
        (
            "user",
            "groups",
            "verb",
            "apiGroup",
            "resource",
            "subresource",
            "name",
            "namespace",
            "roleRef",
            "roleKind",
        ),
    )
    user = _text(body["user"], 64)
    if USER.match(user) is None:
        _fail()
    groups = []
    for item in _items(body["groups"], 0, MAX_GROUPS):
        if not isinstance(item, str) or USER.match(item) is None or item in groups:
            _fail()
        groups.append(item)
    verb = _text(body["verb"], 16)
    if VERB.match(verb) is None:
        _fail()
    api_group = _text(body["apiGroup"], 64, 0)
    if api_group and API.match(api_group) is None:
        _fail()
    resource = _text(body["resource"], 64)
    if RESOURCE.match(resource) is None:
        _fail()
    subresource = _text(body["subresource"], 32, 0)
    if SUB.match(subresource) is None:
        _fail()
    name = _text(body["name"], 63, 0)
    if NAME.match(name) is None:
        _fail()
    namespace = _text(body["namespace"], 63)
    if DNS.match(namespace) is None:
        _fail()
    role_ref = _text(body["roleRef"], 63, 0)
    if role_ref and DNS.match(role_ref) is None:
        _fail()
    role_kind = body["roleKind"]
    if role_kind not in ("", "Role", "ClusterRole"):
        _fail()
    if bool(role_ref) != bool(role_kind):
        _fail()
    return {
        "user": user,
        "groups": groups,
        "verb": verb,
        "apiGroup": api_group,
        "resource": resource,
        "subresource": subresource,
        "name": name,
        "namespace": namespace,
        "roleRef": role_ref,
        "roleKind": role_kind,
    }


def resolve_binding(configured, request):
    """Match user, groups and service accounts against the bindings."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    matched = []
    for binding in configured["bindings"]:
        for subject in binding["subjects"]:
            if subject["kind"] == "User" and subject["name"] == body["user"]:
                matched.append(binding)
                break
            if subject["kind"] == "Group" and subject["name"] in body["groups"]:
                matched.append(binding)
                break
            if (
                subject["kind"] == "ServiceAccount"
                and subject["name"] == body["user"]
                and subject["namespace"] == body["namespace"]
            ):
                matched.append(binding)
                break
    if not matched:
        return _skip("binding", "unbound")
    refs = []
    for binding in matched:
        key = (binding["roleKind"], binding["roleRef"])
        if key not in refs:
            refs.append(key)
    state = dict(configured)
    state.update(
        {
            "state": "bound",
            "stage": "binding",
            "stages": list(STAGES[:2]),
            "bindings": [binding["name"] for binding in matched],
            "refs": refs,
            "user": body["user"],
            "groups": body["groups"],
            "request_namespace": body["namespace"],
        }
    )
    return state


def _pool_of(roles):
    return {(role["kind"], role["name"]): role for role in roles}


def _rule_key(rule):
    return (
        tuple(rule["apiGroups"]),
        tuple(rule["resources"]),
        tuple(rule["verbs"]),
        tuple(rule["resourceNames"]),
    )


def _dedupe(rules):
    kept = []
    seen = set()
    for rule in rules:
        key = _rule_key(rule)
        if key in seen:
            continue
        seen.add(key)
        kept.append(rule)
    return kept


def _expand(role, pool, cache, stack):
    """Recursively expand aggregation selectors; own rules come first."""
    key = (role["kind"], role["name"])
    if key in cache:
        return cache[key]
    if key in stack:
        # An aggregation cycle (including a self-loop) is invalid.
        _fail()
    stack = stack | {key}
    own = [dict(rule) for rule in role["rules"]]
    aggregated = []
    picked = set()
    for selector in role["aggregation"]:
        for candidate in pool.values():
            if candidate["kind"] != role["kind"]:
                continue
            if candidate["labels"].get(selector["key"]) != selector["value"]:
                continue
            cand_key = (candidate["kind"], candidate["name"])
            if cand_key in picked:
                continue
            picked.add(cand_key)
            aggregated.extend(_expand(candidate, pool, cache, stack))
    combined = _dedupe(own + aggregated)
    cache[key] = combined
    return combined


def expand_roles(bound):
    """Expand aggregation transitively and keep the first copy of a rule."""
    if bound.get("state") != "bound":
        return bound
    pool = _pool_of(bound["roles"])
    cache = {}
    permissions = []
    keys = set()
    for kind, name in bound["refs"]:
        role = pool[(kind, name)]
        for rule in _expand(role, pool, cache, frozenset()):
            key = _rule_key(rule)
            if key in keys:
                continue
            keys.add(key)
            permissions.append(
                {
                    "role": role["name"],
                    "kind": kind,
                    "apiGroups": list(rule["apiGroups"]),
                    "resources": list(rule["resources"]),
                    "verbs": list(rule["verbs"]),
                    "resourceNames": list(rule["resourceNames"]),
                }
            )
    state = dict(bound)
    state.update(
        {
            "state": "expanded",
            "stage": "aggregate",
            "stages": list(STAGES[:3]),
            "permissions": permissions,
        }
    )
    return state


def _group_matches(groups, group):
    for pattern in groups:
        if pattern == "*" or pattern == group:
            return True
    return False


def _resource_matches(resources, token):
    for pattern in resources:
        if pattern == "*" or pattern == token:
            return True
        # "pods/*" wildcard covers the subresources of pods, not bare pods.
        if pattern.endswith("/*") and token.startswith(pattern[:-1]):
            return True
    return False


def _verb_matches(verbs, verb):
    for pattern in verbs:
        if pattern == "*" or pattern == verb:
            return True
    return False


def _perm_allows(perm, group, resource, verb, name, request_ns, doc_ns):
    # A Role only speaks in the document namespace; a ClusterRole everywhere.
    if perm["kind"] == "Role" and request_ns != doc_ns:
        return False
    if not _group_matches(perm["apiGroups"], group):
        return False
    if not _resource_matches(perm["resources"], resource):
        return False
    if not _verb_matches(perm["verbs"], verb):
        return False
    names = perm["resourceNames"]
    if names and (name is None or name == "" or name not in names):
        return False
    return True


def _has(perms, group, resource, verb, name, request_ns, doc_ns):
    return any(
        _perm_allows(perm, group, resource, verb, name, request_ns, doc_ns)
        for perm in perms
    )


def _grantable(perms, group, resource, verb, target_names, request_ns, doc_ns):
    """Whether the actor's own rights may grant this combination and names."""
    found = False
    unrestricted = False
    held = set()
    for perm in perms:
        if perm["kind"] == "Role" and request_ns != doc_ns:
            continue
        if not _group_matches(perm["apiGroups"], group):
            continue
        if not _resource_matches(perm["resources"], resource):
            continue
        if not _verb_matches(perm["verbs"], verb):
            continue
        found = True
        if not perm["resourceNames"]:
            unrestricted = True
        else:
            held.update(perm["resourceNames"])
    if not found:
        return False
    if unrestricted:
        return True
    # A name-restricted actor cannot grant an unrestricted rule, and the
    # granted names must stay inside the names the actor may hand out.
    if not target_names:
        return False
    return set(target_names).issubset(held)


def _covers(perms, rule, request_ns, doc_ns):
    for group in rule["apiGroups"]:
        for resource in rule["resources"]:
            for verb in rule["verbs"]:
                if not _grantable(
                    perms, group, resource, verb, rule["resourceNames"], request_ns, doc_ns
                ):
                    return False
    return True


def check_escalation(expanded, request):
    """Refuse to grant rights the actor does not already hold."""
    if expanded.get("state") != "expanded":
        return expanded
    body = _request(request)
    actor = expanded["permissions"]
    target_rules = []
    target = ""
    target_kind = ""
    if body["roleRef"]:
        pool = _pool_of(expanded["roles"])
        key = (body["roleKind"], body["roleRef"])
        if key not in pool:
            return _skip("escalate", "unknown_role")
        target_rules = _expand(pool[key], pool, {}, frozenset())
        target = body["roleRef"]
        target_kind = body["roleKind"]
    if target:
        granted_resource = "roles" if target_kind == "Role" else "clusterroles"
        for needed in ("escalate", "bind"):
            if not _has(
                actor,
                "rbac.authorization.k8s.io",
                granted_resource,
                needed,
                target,
                body["namespace"],
                expanded["namespace"],
            ):
                return _skip("escalate", needed)
        for rule in target_rules:
            if not _covers(actor, rule, body["namespace"], expanded["namespace"]):
                return _skip("escalate", "grant")
    state = dict(expanded)
    state.update(
        {
            "state": "escalated",
            "stage": "escalate",
            "stages": list(STAGES[:4]),
            "target": target,
        }
    )
    return state


def authorize(escalated, request):
    """Match the request against the expanded permissions."""
    if escalated.get("state") != "escalated":
        return escalated
    body = _request(request)
    matched = []
    probe = body["resource"] + "/" + body["subresource"] if body["subresource"] else body["resource"]
    for perm in escalated["permissions"]:
        if not _perm_allows(
            perm,
            body["apiGroup"],
            probe,
            body["verb"],
            body["name"],
            body["namespace"],
            escalated["namespace"],
        ):
            continue
        if perm["role"] not in matched:
            matched.append(perm["role"])
    if not matched:
        return _skip("authorize", "denied")
    state = dict(escalated)
    state.update(
        {
            "state": "allowed",
            "stage": "authorize",
            "stages": list(STAGES[:5]),
            "allowed": True,
            "verb": body["verb"],
            "apiGroup": body["apiGroup"],
            "resource": body["resource"],
            "subresource": body["subresource"],
            "name": body["name"],
            "request_namespace": body["namespace"],
            "matched": matched,
        }
    )
    return state


def audit(allowed, now):
    """Bind the decision to a digest and a handle."""
    if allowed.get("state") != "allowed":
        return allowed
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join(
        [
            allowed["user"],
            allowed["request_namespace"],
            allowed["apiGroup"],
            allowed["resource"],
            allowed["subresource"],
            allowed["name"],
            allowed["verb"],
            ",".join(sorted(allowed["matched"])),
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(allowed)
    state.update(
        {
            "state": "audited",
            "stage": "audit",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "rbac_" + digest,
            "stamp": stamp,
        }
    )
    return state


def run_request(document, request, now):
    """Drive policy, binding, aggregate, escalate, authorize and audit."""
    try:
        configured = compile_policy(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_policy")
    try:
        bound = resolve_binding(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("binding", "malformed_binding")
    if bound["state"] != "bound":
        return bound
    try:
        expanded = expand_roles(bound)
    except (ValueError, TypeError, KeyError):
        return _rejected("aggregate", "malformed_aggregate")
    if expanded["state"] != "expanded":
        return expanded
    try:
        escalated = check_escalation(expanded, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("escalate", "malformed_escalate")
    if escalated["state"] != "escalated":
        return escalated
    try:
        decision = authorize(escalated, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("authorize", "malformed_authorize")
    if decision["state"] != "allowed":
        return decision
    try:
        return audit(decision, now)
    except (ValueError, TypeError):
        return _rejected("audit", "malformed_audit")
