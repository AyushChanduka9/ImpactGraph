from impactgraph.continuity import check_continuity, check_rule, resolve_selector


def test_all_rules_hold_on_baseline(graph, dataset):
    results = check_continuity(graph, dataset.continuity_rules)
    assert results and all(r.satisfied for r in results), [r for r in results if not r.satisfied]


def _rule(dataset, rid):
    return next(r for r in dataset.continuity_rules if r.id == rid)


def test_rule_selector_resolution(graph, dataset):
    srcs = resolve_selector(graph, _rule(dataset, "cr-endpoint-dns").sources)
    assert "stu-ep-laptops" in srcs and "adm-ep-finance" in srcs
    assert "gst-ep-devices" not in srcs and "stu-wlc" not in srcs  # type filter narrows zones
    apps = resolve_selector(graph, _rule(dataset, "cr-app-databases").sources)
    assert "app-erp" in apps and "db-erp" not in apps


def test_cutting_essential_path_violates_rule(graph, dataset):
    rule = _rule(dataset, "cr-student-portal-lms")
    # removing the user-side core switch (only uplink of all user zones) breaks student -> portal
    res = check_rule(graph, rule, removed_nodes={"core-sw-a"})
    assert not res.satisfied and any("cannot reach" in v for v in res.violations)


def test_targeted_cut_preserves_flows(graph, dataset):
    # cutting guest NAT <-> perimeter uplink must not affect essential college flows
    cuts = {"netw__gst-nat-gateway__per-perimeter-firewall", "netw__per-perimeter-firewall__gst-nat-gateway"}
    assert all(r.satisfied for r in check_continuity(graph, dataset.continuity_rules, removed_edges=cuts))


def test_removing_essential_dependency_is_flagged(graph, dataset):
    res = check_rule(graph, _rule(dataset, "cr-app-databases"), removed_edges={"data__app-erp__db-erp"})
    assert not res.satisfied and "data__app-erp__db-erp" in res.violations[0]
    res = check_rule(graph, _rule(dataset, "cr-app-identity"), removed_nodes={"svc-sso-idp"})
    assert not res.satisfied


def test_payment_gateway_rule_uses_api_edges(graph, dataset):
    rule = _rule(dataset, "cr-finance-payment")
    assert check_rule(graph, rule).satisfied
    res = check_rule(graph, rule, removed_edges={"api___app-finance__api-payment-gateway"})
    assert not res.satisfied and "app-finance cannot reach api-payment-gateway" in res.violations
