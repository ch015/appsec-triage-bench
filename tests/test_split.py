from appsec_triage_bench.split.groups import GroupSpec, assign, jaccard, shingles, split_cases

SPEC = GroupSpec.from_dict({
    "group_by": ["category", "sink"],
    "sources": {"param": r"getParameter\("},
    "sinks": {"sqli": {"query": r"executeQuery\(", "update": r"executeUpdate\("},
              "xss": {"print": r"print\("}},
    "propagation": {"sb": "StringBuilder"},
})


BODY = " ".join(f"int a{i} = {i} + b{i};" for i in range(30))


def src(sink, extra=""):
    return (f'String v = request.getParameter("p"); {extra}\n{BODY}\n'
            f'stmt.{sink}("q" + v);\n')


def cases():
    srcs, cats = {}, {}
    for i in range(12):
        srcs[f"C{i:02d}"] = src("executeQuery" if i % 2 else "executeUpdate", f"int x{i} = {i};")
        cats[f"C{i:02d}"] = "sqli"
    for i in range(12, 18):
        srcs[f"C{i:02d}"] = f"out.print(v{i});\n"
        cats[f"C{i:02d}"] = "xss"
    return srcs, cats


def test_signature_and_groups_never_straddle_split():
    srcs, cats = cases()
    res = split_cases(srcs, cats, SPEC, seed=1, near_dup_threshold=1.01)
    sides_by_group = {}
    for c in res["cases"].values():
        sides_by_group.setdefault(c["group"], set()).add(c["split"])
    assert all(len(s) == 1 for s in sides_by_group.values())
    assert res["cases"]["C01"]["signature"]["sink"] == "query"
    assert res["cases"]["C00"]["signature"]["source"] == "param"
    assert res["cases"]["C12"]["signature"]["source"] == "unknown"
    assert res["summary"]["base_groups"] == 3


def test_split_is_deterministic_and_seed_dependent():
    srcs, cats = cases()
    a = split_cases(srcs, cats, SPEC, seed=1)
    assert a == split_cases(srcs, cats, SPEC, seed=1)
    many = {f"g{i}": [f"c{i}"] for i in range(40)}
    cat = {f"c{i}": "x" for i in range(40)}
    assert assign(many, cat, 1, 0.5) != assign(many, cat, 2, 0.5)


def test_near_duplicates_are_merged():
    srcs, cats = cases()
    res = split_cases(srcs, cats, SPEC, seed=3, near_dup_threshold=0.3)
    s = res["summary"]
    assert s["near_dup_pairs"] > 0 and s["near_dup_pairs_crossing_split"] == 0
    assert s["groups_after_merge"] < s["base_groups"]


def test_jaccard():
    a = shingles("a b c d e f g")
    assert jaccard(a, a) == 1.0 and jaccard(a, shingles("x y z w v u t")) == 0.0
