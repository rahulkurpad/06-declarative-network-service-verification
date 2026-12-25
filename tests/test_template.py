import pytest

from nstl.generator import template_example
from nstl.template import TemplateError, expand
from nstl.verifier import errors, verify


def test_typed_and_interpolated_substitution():
    out = expand({"params": {"n": 3, "who": "x"}, "a": "${n}", "b": "id-${who}-${n}"})
    assert out == {"a": 3, "b": "id-x-3"}


def test_repeat_expands_in_place():
    out = expand({"params": {"n": 3}, "xs": [{"k": 0}, {"$repeat": {"count": "${n}", "var": "i", "start": 1},
                                                      "$body": {"name": "w-${i}", "i": "${i}"}}]})
    assert [x.get("name") for x in out["xs"]] == [None, "w-1", "w-2", "w-3"]
    assert out["xs"][3]["i"] == 3


def test_overrides_and_errors():
    assert expand({"params": {"n": 1}, "a": "${n}"}, {"n": 5})["a"] == 5
    with pytest.raises(TemplateError):
        expand({"params": {}, "a": "${missing}"})
    with pytest.raises(TemplateError):
        expand({"params": {"n": 1}}, {"other": 2})
    with pytest.raises(TemplateError):
        expand({"params": {"n": -1}, "xs": [{"$repeat": {"count": "${n}"}, "$body": {}}]})


def test_example_template_expands_to_clean_document():
    for replicas in (1, 3, 8):
        doc = expand(template_example(replicas))
        assert "params" not in doc
        assert errors(verify(doc)) == []
        assert len(doc["services"]) == replicas + 1
