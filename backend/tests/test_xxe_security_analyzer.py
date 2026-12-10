from app.security_analyzer import scan_security_issues


def xxe_findings(code, language="python"):
    return [
        item for item in scan_security_issues(code, language)
        if item["rule_id"] == "SECURITY-XXE-001"
    ]


def test_detects_lxml_resolve_entities_true():
    assert xxe_findings("parser = etree.XMLParser(resolve_entities=True)")


def test_detects_lxml_load_dtd_true():
    assert xxe_findings("parser = etree.XMLParser(load_dtd=True)")


def test_detects_lxml_no_network_false():
    assert xxe_findings("parser = etree.XMLParser(no_network=False)")


def test_detects_multiple_unsafe_python_options_once_per_line():
    result = xxe_findings("parser = etree.XMLParser(resolve_entities=True, load_dtd=True)")
    assert len(result) == 1


def test_detects_python_option_with_spaces():
    assert xxe_findings("parser = etree.XMLParser(resolve_entities = True)")


def test_detects_javascript_resolve_entities():
    assert xxe_findings("const parser = new XMLParser({ resolveEntities: true });", "javascript")


def test_detects_javascript_external_entities():
    assert xxe_findings("parseXml(xml, { externalEntities: true });", "javascript")


def test_detects_javascript_process_entities():
    assert xxe_findings("parse(xml, { processEntities: true });", "javascript")


def test_detects_javascript_noent_option():
    assert xxe_findings("parseXml(xml, { noent: true });", "javascript")


def test_detects_typescript_external_entity_option():
    assert xxe_findings("const opts = { externalEntities: true };", "typescript")


def test_ignores_resolve_entities_false():
    assert not xxe_findings("parser = etree.XMLParser(resolve_entities=False)")


def test_ignores_load_dtd_false():
    assert not xxe_findings("parser = etree.XMLParser(load_dtd=False)")


def test_ignores_no_network_true():
    assert not xxe_findings("parser = etree.XMLParser(no_network=True)")


def test_ignores_safe_javascript_false_option():
    assert not xxe_findings("parseXml(xml, { externalEntities: false });", "javascript")


def test_ignores_comment():
    assert not xxe_findings("# parser = etree.XMLParser(resolve_entities=True)")


def test_finding_has_high_severity_and_recommendation():
    finding = xxe_findings("parser = etree.XMLParser(resolve_entities=True)")[0]
    assert finding["severity"] == "high"
    assert finding["recommendation"]


def test_finding_reports_line_number():
    code = "value = 1\nparser = etree.XMLParser(load_dtd=True)"
    assert xxe_findings(code)[0]["line"] == 2


def test_ignores_unsupported_language():
    # The public scanner rejects unsupported languages before feature scanners run.
    try:
        scan_security_issues("parser = etree.XMLParser(resolve_entities=True)", "java")
    except ValueError:
        pass
    else:
        raise AssertionError("Unsupported languages must be rejected")
