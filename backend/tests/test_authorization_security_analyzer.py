import pytest

from app.security_analyzer import scan_security_issues


def get_authorization_findings(code, language="python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-AUTHZ-001"
    ]


def test_detects_django_object_lookup_using_request_get_id():
    code = "document = Document.objects.get(id=request.GET.get('id'))"
    assert get_authorization_findings(code)


def test_detects_django_object_lookup_using_request_user_supplied_pk():
    code = "record = Record.objects.get(pk=request.data['record_id'])"
    assert get_authorization_findings(code)


def test_detects_django_object_lookup_using_request_args():
    code = "account = Account.objects.get(id=request.args.get('account_id'))"
    assert get_authorization_findings(code)


def test_detects_sqlalchemy_query_get_using_request_id():
    code = "document = Document.query.get(request.args.get('id'))"
    assert get_authorization_findings(code)


def test_detects_sqlalchemy_session_get_using_request_id():
    code = "document = db.session.get(Document, request.args.get('id'))"
    assert get_authorization_findings(code)


def test_detects_mongoose_find_by_id_using_route_parameter():
    code = "const document = await Document.findById(req.params.id);"
    assert get_authorization_findings(code, "javascript")


def test_detects_mongoose_find_by_id_and_update_using_route_parameter():
    code = "await Document.findByIdAndUpdate(req.params.id, req.body);"
    assert get_authorization_findings(code, "javascript")


def test_detects_mongoose_find_one_using_request_identifier():
    code = "const document = await Document.findOne({ _id: req.params.id });"
    assert get_authorization_findings(code, "javascript")


def test_detects_typescript_find_by_id_using_request_identifier():
    code = "const item: Item = await Item.findById(req.query.itemId);"
    assert get_authorization_findings(code, "typescript")


def test_reports_high_severity_and_recommendation():
    code = "document = Document.objects.get(id=request.GET.get('id'))"
    finding = get_authorization_findings(code)[0]
    assert finding["severity"] == "high"
    assert "authorization" in finding["recommendation"].lower()


def test_does_not_flag_django_lookup_scoped_to_authenticated_user():
    code = "document = Document.objects.get(id=request.GET.get('id'), owner=request.user)"
    assert get_authorization_findings(code) == []


def test_does_not_flag_mongoose_lookup_scoped_to_authenticated_user():
    code = "const document = await Document.findOne({ _id: req.params.id, owner: req.user.id });"
    assert get_authorization_findings(code, "javascript") == []


def test_does_not_flag_fixed_identifier_lookup():
    code = "document = Document.objects.get(id=42)"
    assert get_authorization_findings(code) == []


def test_ignores_authorization_examples_in_comments():
    code = "# document = Document.objects.get(id=request.GET.get('id'))"
    assert get_authorization_findings(code) == []
