import pytest

from appsec_triage_bench.cwe import CategoryMap, CweGraph

XML = """<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="9.99" Date="2026-01-01">
<Weaknesses>
  <Weakness ID="89" Name="SQLi"><Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="943" View_ID="1000" Ordinal="Primary"/>
    <Related_Weakness Nature="ChildOf" CWE_ID="1019" View_ID="928"/>
  </Related_Weaknesses></Weakness>
  <Weakness ID="943" Name="Data Query"><Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000" Ordinal="Primary"/>
  </Related_Weaknesses></Weakness>
  <Weakness ID="74" Name="Injection"><Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="707" View_ID="1000" Ordinal="Primary"/>
  </Related_Weaknesses></Weakness>
  <Weakness ID="564" Name="Hibernate SQLi"><Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="89" View_ID="1000" Ordinal="Primary"/>
    <Related_Weakness Nature="CanPrecede" CWE_ID="1" View_ID="1000"/>
  </Related_Weaknesses></Weakness>
</Weaknesses>
</Weakness_Catalog>
"""


def test_graph_from_xml_uses_view_1000_childof_only(tmp_path):
    p = tmp_path / "cwec.xml"
    p.write_text(XML)
    g = CweGraph.from_xml(p)
    assert g.version == "9.99"
    assert g.parents == {89: {943}, 943: {74}, 74: {707}, 564: {89}}
    assert g.distance(564, 89) == 1
    assert g.distance(89, 564) == 1
    assert g.distance(564, 74) is None          # 3 steps > limit 2
    assert g.distance(564, 74, limit=3) == 3
    assert g.distance(89, 1019) is None         # other view ignored
    assert g.same_category(89, 74) and not g.same_category(564, 707)


def test_category_map_exact_and_same_category(tmp_path):
    spec = tmp_path / "map.yaml"
    spec.write_text("match: exact\ncategories:\n  sqli: {cwe: 89, accept: [564]}\n")
    m = CategoryMap.load(spec)
    assert m.matches("sqli", [89]) and m.matches("sqli", [564]) and not m.matches("sqli", [943])
    with pytest.raises(KeyError):
        m.matches("xss", [79])
    spec.write_text("match: same-category\nmax_distance: 1\ncategories:\n  sqli: {cwe: 89}\n")
    m2 = CategoryMap.load(spec)
    g = CweGraph.from_edges([(89, 943), (943, 74)])
    assert m2.matches("sqli", [943], g) and not m2.matches("sqli", [74], g)
    with pytest.raises(ValueError):
        m2.matches("sqli", [943])
