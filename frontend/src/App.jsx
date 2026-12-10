
import { useEffect, useState } from "react";
import Editor from "@monaco-editor/react";
import {
  Sparkles,
  Code2,
  History,
  BookOpen,
  User,
  Copy,
  Download,
  Settings,
  Play,
  Pencil,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Clock,
  Trash2,
  FileCode2,
  X,
  GitBranch,
  MessageSquareText,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import "./App.css";

const API_URL = "http://127.0.0.1:8000";

const initialCode = `function calculateTotal(price, quantity) {
  let unused = 10;

  if (price < 0) {
    console.log("Invalid price");
  }

  return price * quantity;
}

calculateTotal(100, 2);`;

const languages = [
  "javascript",
  "typescript",
  "python",
  "java",
  "c",
  "cpp",
  "csharp",
  "html",
  "css",
  "php",
  "ruby",
  "go",
  "rust",
  "sql",
  "bash",
];


// Render the backend's Markdown as React elements (without injecting HTML).
function normalizeMarkdown(value) {
  return String(value || "")
    .replace(/\r\n?/g, "\n")
    // The local AI model sometimes escapes Markdown markers unnecessarily.
    .replace(/\\(?=#{1,6}\s)/g, "")
    .replace(/\\([`*_~])/g, "$1");
}

function renderInlineMarkdown(text) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);

  return parts.map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return <strong key={index}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code
          key={index}
          style={{
            background: "rgba(148, 163, 184, 0.16)",
            borderRadius: "4px",
            padding: "2px 5px",
            fontSize: "0.92em",
          }}
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith("*") && part.endsWith("*")) {
      return <em key={index}>{part.slice(1, -1)}</em>;
    }
    return part;
  });
}

function MarkdownContent({ content }) {
  const lines = normalizeMarkdown(content).split("\n");
  const elements = [];
  let index = 0;

  while (index < lines.length) {
    const line = lines[index];
    const trimmed = line.trim();

    if (!trimmed) {
      index += 1;
      continue;
    }

    // Fenced code blocks.
    if (trimmed.startsWith("```")) {
      const language = trimmed.slice(3).trim();
      index += 1;
      const codeLines = [];

      while (
        index < lines.length &&
        !lines[index].trim().startsWith("```")
      ) {
        codeLines.push(lines[index]);
        index += 1;
      }

      if (index < lines.length) index += 1;

      elements.push(
        <pre
          key={`code-${index}`}
          style={{
            overflowX: "auto",
            padding: "12px",
            borderRadius: "8px",
            background: "rgba(0, 0, 0, 0.28)",
            whiteSpace: "pre",
          }}
        >
          {language && (
            <span
              style={{
                display: "block",
                opacity: 0.65,
                fontSize: "0.75em",
                marginBottom: "8px",
              }}
            >
              {language}
            </span>
          )}
          <code>{codeLines.join("\n")}</code>
        </pre>
      );
      continue;
    }

    const heading = trimmed.match(/^(#{1,6})\s+(.+)$/);
    if (heading) {
      const level = heading[1].length;
      const HeadingTag = `h${Math.min(level, 4)}`;
      elements.push(
        <HeadingTag
          key={`heading-${index}`}
          style={{ margin: "18px 0 8px", lineHeight: 1.35 }}
        >
          {renderInlineMarkdown(heading[2])}
        </HeadingTag>
      );
      index += 1;
      continue;
    }

    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      elements.push(
        <hr
          key={`hr-${index}`}
          style={{
            border: 0,
            borderTop: "1px solid rgba(148, 163, 184, 0.25)",
            margin: "14px 0",
          }}
        />
      );
      index += 1;
      continue;
    }

    // Unordered and ordered lists.
    const unordered = trimmed.match(/^[-*+]\s+(.+)$/);
    const ordered = trimmed.match(/^\d+[.)]\s+(.+)$/);
    if (unordered || ordered) {
      const isOrdered = Boolean(ordered);
      const ListTag = isOrdered ? "ol" : "ul";
      const items = [];

      while (index < lines.length) {
        const current = lines[index].trim();
        const match = isOrdered
          ? current.match(/^\d+[.)]\s+(.+)$/)
          : current.match(/^[-*+]\s+(.+)$/);

        if (!match) break;

        items.push(
          <li key={`li-${index}`} style={{ marginBottom: "6px" }}>
            {renderInlineMarkdown(match[1])}
          </li>
        );
        index += 1;
      }

      elements.push(
        <ListTag
          key={`list-${index}`}
          style={{ paddingLeft: "24px", margin: "8px 0 14px" }}
        >
          {items}
        </ListTag>
      );
      continue;
    }

    if (trimmed.startsWith(">")) {
      elements.push(
        <blockquote
          key={`quote-${index}`}
          style={{
            margin: "10px 0",
            padding: "8px 12px",
            borderLeft: "3px solid #8b5cf6",
            background: "rgba(139, 92, 246, 0.08)",
          }}
        >
          {renderInlineMarkdown(trimmed.replace(/^>\s?/, ""))}
        </blockquote>
      );
      index += 1;
      continue;
    }

    // Join consecutive ordinary lines into one paragraph.
    const paragraph = [trimmed];
    index += 1;

    while (index < lines.length) {
      const next = lines[index].trim();
      if (
        !next ||
        /^#{1,6}\s/.test(next) ||
        next.startsWith("```") ||
        /^[-*+]\s+/.test(next) ||
        /^\d+[.)]\s+/.test(next) ||
        next.startsWith(">")
      ) {
        break;
      }
      paragraph.push(next);
      index += 1;
    }

    elements.push(
      <p key={`paragraph-${index}`} style={{ margin: "8px 0", lineHeight: 1.65 }}>
        {renderInlineMarkdown(paragraph.join(" "))}
      </p>
    );
  }

  return <div className="markdown-content">{elements}</div>;
}

function App() {
  const [code, setCode] = useState(initialCode);
  const [language, setLanguage] = useState("javascript");
  const [activePage, setActivePage] = useState("review");

  const [reviewResult, setReviewResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const [fixedCode, setFixedCode] = useState("");
  const [fixLoading, setFixLoading] = useState(false);

  const [explanation, setExplanation] = useState("");
  const [explainLoading, setExplainLoading] = useState(false);

  const [message, setMessage] = useState("");

  const [historyItems, setHistoryItems] = useState(() => {
    try {
      return JSON.parse(
        localStorage.getItem("devpilot-history") || "[]"
      );
    } catch {
      return [];
    }
  });

  useEffect(() => {
    localStorage.setItem(
      "devpilot-history",
      JSON.stringify(historyItems)
    );
  }, [historyItems]);

  // ==========================================
  // 1. ANALYZE CODE
  // ==========================================

  async function analyzeCode() {
    if (!code.trim()) {
      setMessage("Please enter some code before analyzing.");
      return;
    }

    setLoading(true);
    setMessage("");
    setReviewResult(null);
    setExplanation("");
    setFixedCode("");

    try {
      const response = await fetch(`${API_URL}/api/review`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          code,
          language: language.toLowerCase(),
        }),
      });

      if (!response.ok) {
        throw new Error(
          `Server returned status ${response.status}`
        );
      }

      const data = await response.json();

      setReviewResult(data);

      const newItem = {
        id: Date.now(),
        language,
        code,
        result: data,
        date: new Date().toLocaleString(),
      };

      setHistoryItems((previous) => [
        newItem,
        ...previous,
      ]);

      setMessage("Code analysis completed successfully.");
    } catch (error) {
      setMessage(`Analysis failed: ${error.message}`);
    } finally {
      setLoading(false);
    }
  }

  // ==========================================
  // 2. FIX CODE
  // ==========================================

  async function fixCode() {
    if (!code.trim()) {
      setMessage("Please enter code before requesting a fix.");
      return;
    }

    setFixLoading(true);
    setMessage("");
    setFixedCode("");

    try {
      const response = await fetch(`${API_URL}/api/fix`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          code,
          language: language.toLowerCase(),
        }),
      });

      if (!response.ok) {
        throw new Error(
          `Server returned status ${response.status}`
        );
      }

      const data = await response.json();

      if (!data.fixed_code) {
        throw new Error(
          "The backend did not return fixed_code."
        );
      }

      setFixedCode(data.fixed_code);

      setMessage(
        data.message || "AI response received."
      );
    } catch (error) {
      setMessage(`Unable to fix code: ${error.message}`);
    } finally {
      setFixLoading(false);
    }
  }

  // ==========================================
  // 3. EXPLAIN CODE
  // ==========================================

  async function explainCode() {
    if (!code.trim()) {
      setMessage(
        "Please enter code before requesting an explanation."
      );
      return;
    }

    setExplainLoading(true);
    setMessage("");
    setExplanation("");

    try {
      const response = await fetch(`${API_URL}/api/explain`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          code,
          language: language.toLowerCase(),
        }),
      });

      if (!response.ok) {
        throw new Error(
          `Server returned status ${response.status}`
        );
      }

      const data = await response.json();

      if (!data.explanation) {
        throw new Error(
          "The backend did not return an explanation."
        );
      }

      setExplanation(data.explanation);

      setMessage(
        data.message || "Code explanation generated successfully."
      );
    } catch (error) {
      setMessage(
        `Unable to explain code: ${error.message}`
      );
    } finally {
      setExplainLoading(false);
    }
  }

  // ==========================================
  // 4. COPY REPORT
  // ==========================================

  async function copyReport() {
    if (!reviewResult && !explanation) {
      setMessage("There is no report to copy yet.");
      return;
    }

    try {
      const report = {
        review: reviewResult,
        explanation: explanation || null,
      };

      await navigator.clipboard.writeText(
        JSON.stringify(report, null, 2)
      );

      setMessage("Report copied successfully.");
    } catch {
      setMessage("Unable to copy report.");
    }
  }

  // ==========================================
  // 5. DOWNLOAD CODE
  // ==========================================

  function downloadCode() {
    const extensionMap = {
      javascript: "js",
      typescript: "ts",
      python: "py",
      java: "java",
      c: "c",
      cpp: "cpp",
      csharp: "cs",
      html: "html",
      css: "css",
      php: "php",
      ruby: "rb",
      go: "go",
      rust: "rs",
      sql: "sql",
      bash: "sh",
    };

    const extension = extensionMap[language] || "txt";

    const blob = new Blob([code], {
      type: "text/plain",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `devpilot-code.${extension}`;
    link.click();

    URL.revokeObjectURL(url);
  }

  // ==========================================
  // 6. HISTORY
  // ==========================================

  function clearHistory() {
    setHistoryItems([]);
    localStorage.removeItem("devpilot-history");
  }

  function loadHistory(item) {
    setCode(item.code);
    setLanguage(item.language);
    setReviewResult(item.result);
    setExplanation("");
    setFixedCode("");
    setActivePage("review");
    setMessage("Previous review loaded.");
  }

  function deleteHistory(id) {
    setHistoryItems((previous) =>
      previous.filter((item) => item.id !== id)
    );
  }

  // ==========================================
  // 7. RESPONSE HELPERS
  // ==========================================

  function getIssues(data) {
    if (!data) return [];

    const possibleArrays = [
      data.suggestions,
      data.issues,
      data.static_analysis?.suggestions,
      data.static_analysis?.issues,
      data.static_analysis?.findings,
      data.analysis?.suggestions,
      data.analysis?.issues,
      data.results?.suggestions,
      data.results?.issues,
    ];

    for (const item of possibleArrays) {
      if (Array.isArray(item)) {
        return item;
      }
    }

    return [];
  }

  function getSecurityIssues(data) {
    if (!data) return [];

    const possibleArrays = [
      data.security_issues,
      data.security_analysis?.issues,
      data.security_analysis?.findings,
      data.security?.issues,
      data.security?.findings,
    ];

    for (const item of possibleArrays) {
      if (Array.isArray(item)) {
        return item;
      }
    }

    return [];
  }

  function getAIReview(data) {
    if (!data) return "";

    return (
      data.ai_review ||
      data.ai_analysis ||
      data.ai_feedback ||
      data.ai_result ||
      data.review ||
      ""
    );
  }

  function getCount(data, type) {
    if (!data) return 0;

    const direct = data[type];

    if (typeof direct === "number") {
      return direct;
    }

    const nested =
      data.static_analysis?.[type] ??
      data.summary?.[type] ??
      data.metrics?.[type];

    if (typeof nested === "number") {
      return nested;
    }

    return 0;
  }

  function getSecurityCount(data, securityIssues) {
    if (!data) return securityIssues.length;

    if (typeof data.security_issue_count === "number") {
      return data.security_issue_count;
    }

    return securityIssues.length;
  }

  // ==========================================
  // 8. SECURITY ANALYSIS SECTION
  // ==========================================

  function renderSecurityAnalysis(securityIssues) {
    const highCount = securityIssues.filter(
      (issue) =>
        String(issue.severity).toLowerCase() === "high"
    ).length;

    const mediumCount = securityIssues.filter(
      (issue) =>
        String(issue.severity).toLowerCase() === "medium"
    ).length;

    const lowCount = securityIssues.filter(
      (issue) =>
        String(issue.severity).toLowerCase() === "low"
    ).length;

    return (
      <div className="result-section">
        <div className="section-title">
          <ShieldAlert size={18} />
          <h3>Security Analysis</h3>

          <span className="security-count">
            {securityIssues.length} found
          </span>
        </div>

        {securityIssues.length > 0 ? (
          <>
            <div className="security-summary">
              <div className="security-summary-card high">
                <span>High</span>
                <strong>{highCount}</strong>
              </div>

              <div className="security-summary-card medium">
                <span>Medium</span>
                <strong>{mediumCount}</strong>
              </div>

              <div className="security-summary-card low">
                <span>Low</span>
                <strong>{lowCount}</strong>
              </div>
            </div>

            <div className="issue-list">
              {securityIssues.map((issue, index) => {
                const severity = String(
                  issue.severity || "info"
                ).toLowerCase();

                return (
                  <div
                    className="issue-card security-issue-card"
                    key={`${issue.rule_id || "security"}-${index}`}
                  >
                    <div className="issue-top">
                      <span
                        className={`issue-badge ${severity}`}
                      >
                        {severity.toUpperCase()}
                      </span>

                      {issue.line !== undefined &&
                        issue.line !== null && (
                          <span className="issue-line">
                            Line {issue.line}
                          </span>
                        )}
                    </div>

                    <h4 className="security-category">
                      {issue.category || "Security Vulnerability"}
                    </h4>

                    <p>
                      {issue.message ||
                        "Potential security issue detected."}
                    </p>

                    {issue.rule_id && (
                      <span className="issue-rule">
                        {issue.rule_id}
                      </span>
                    )}

                    {issue.recommendation && (
                      <div className="security-recommendation">
                        <strong>Recommended fix</strong>
                        <p>{issue.recommendation}</p>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </>
        ) : (
          <div className="no-issues">
            <ShieldCheck size={18} />
            No security issues were detected by the scanner.
          </div>
        )}

        <p className="security-disclaimer">
          Security findings are based on source-code patterns.
          Verify each finding before treating it as a confirmed vulnerability.
        </p>
      </div>
    );
  }

  // ==========================================
  // 9. RESULTS PANEL
  // ==========================================

  function renderResults() {
    if (loading || explainLoading) {
      return (
        <div className="empty-state">
          <div className="loading-icon">
            <RefreshCw size={30} />
          </div>

          <h2>
            {loading
              ? "Analyzing your code..."
              : "Explaining your code..."}
          </h2>

          <p>
            DevPilot AI is processing your source code
            and preparing your results.
          </p>

          <div className="loading-bar">
            <div />
          </div>
        </div>
      );
    }

    if (!reviewResult && !explanation) {
      return (
        <div className="empty-state">
          <div className="empty-icon">
            <Sparkles size={32} />
          </div>

          <h2>Your AI review starts here</h2>

          <p>
            Write or paste your code in the editor and click
            Analyze Code or Explain Code.
          </p>

          <div className="empty-features">
            <div>
              <CheckCircle2 size={17} />
              Static code analysis
            </div>

            <div>
              <CheckCircle2 size={17} />
              Security vulnerability scanning
            </div>

            <div>
              <CheckCircle2 size={17} />
              AI-powered feedback
            </div>

            <div>
              <CheckCircle2 size={17} />
              Code quality insights
            </div>
          </div>
        </div>
      );
    }

    const issues = getIssues(reviewResult);
    const securityIssues = getSecurityIssues(reviewResult);
    const aiReview = getAIReview(reviewResult);

    const totalIssues = getCount(
      reviewResult,
      "total_issues"
    );

    const securityCount = getSecurityCount(
      reviewResult,
      securityIssues
    );

    return (
      <div className="results-content">

        {/* AI CODE EXPLANATION */}

        {explanation && (
          <div className="result-section">
            <div className="section-title">
              <MessageSquareText size={18} />
              <h3>AI Code Explanation</h3>
            </div>

            <div className="ai-review-box">
              <div className="ai-review-text">
                <MarkdownContent content={explanation} />
              </div>
            </div>
          </div>
        )}

        {/* REVIEW RESULTS */}

        {reviewResult && (
          <>
            <div className="result-heading">
              <div>
                <span className="success-label">
                  <CheckCircle2 size={15} />
                  Analysis completed
                </span>

                <h2>Review Report</h2>

                <p>
                  Your code analysis results are ready.
                </p>
              </div>
            </div>

            <div className="result-metrics">
              <div className="metric-card">
                <span>Language</span>
                <strong>{language.toUpperCase()}</strong>
              </div>

              <div className="metric-card">
                <span>Lines of code</span>
                <strong>
                  {reviewResult.lines_of_code ??
                    code.split("\n").length}
                </strong>
              </div>

              <div className="metric-card">
                <span>Static issues</span>
                <strong>
                  {totalIssues || issues.length}
                </strong>
              </div>

              <div className="metric-card">
                <span>Security issues</span>
                <strong>{securityCount}</strong>
              </div>
            </div>

            {/* STATIC ANALYSIS */}

            <div className="result-section">
              <div className="section-title">
                <Code2 size={18} />
                <h3>Static Code Analysis</h3>
              </div>

              {issues.length > 0 ? (
                <div className="issue-list">
                  {issues.map((issue, index) => {
                    const issueType =
                      issue.severity ||
                      issue.type ||
                      "Info";

                    const issueClass = String(issueType)
                      .toLowerCase()
                      .replace(/\s+/g, "-");

                    return (
                      <div
                        className="issue-card"
                        key={`${issue.symbol || issue.message}-${index}`}
                      >
                        <div className="issue-top">
                          <span
                            className={`issue-badge ${issueClass}`}
                          >
                            {issueType}
                          </span>

                          {issue.line !== undefined &&
                            issue.line !== null && (
                              <span className="issue-line">
                                Line {issue.line}
                              </span>
                            )}
                        </div>

                        <p>
                          {issue.message ||
                            issue.description ||
                            "No description available."}
                        </p>

                        {(issue.rule || issue.symbol) && (
                          <span className="issue-rule">
                            {issue.rule || issue.symbol}
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="no-issues">
                  <CheckCircle2 size={17} />
                  No static analysis issues were detected.
                </div>
              )}
            </div>

            {/* SECURITY ANALYSIS */}

            {renderSecurityAnalysis(securityIssues)}

            {/* AI CODE REVIEW */}

            <div className="result-section">
              <div className="section-title">
                <Sparkles size={18} />
                <h3>AI-Powered Code Review</h3>
              </div>

              <div className="ai-review-box">
                {typeof aiReview === "string" && aiReview ? (
                  <div className="ai-review-text">
                    <MarkdownContent content={aiReview} />
                  </div>
                ) : (
                  <pre>
                    {JSON.stringify(
                      aiReview || reviewResult,
                      null,
                      2
                    )}
                  </pre>
                )}
              </div>
            </div>

            {/* COMPLETE BACKEND RESPONSE */}

            <div className="result-section">
              <div className="section-title">
                <MessageSquareText size={18} />
                <h3>Complete Backend Response</h3>
              </div>

              <details className="raw-response">
                <summary>
                  View technical response
                </summary>

                <pre>
                  {JSON.stringify(
                    reviewResult,
                    null,
                    2
                  )}
                </pre>
              </details>
            </div>
          </>
        )}
      </div>
    );
  }

  // ==========================================
  // 10. MAIN APPLICATION
  // ==========================================

  return (
    <div className="review-app">

      {/* HEADER */}

      <header className="main-header">
        <div className="brand">
          <div className="brand-icon">
            <GitBranch size={21} />
          </div>

          <div>
            <h1>
              DevPilot <span>AI</span>
            </h1>

            <small>Intelligent Code Review</small>
          </div>
        </div>

        <nav className="main-nav">
          <button
            className={
              activePage === "review" ? "active" : ""
            }
            onClick={() => setActivePage("review")}
          >
            <Code2 size={16} />
            Review My Code
          </button>

          <button
            className={
              activePage === "history" ? "active" : ""
            }
            onClick={() => setActivePage("history")}
          >
            <History size={16} />
            History
          </button>

          <button
            className={
              activePage === "docs" ? "active" : ""
            }
            onClick={() => setActivePage("docs")}
          >
            <BookOpen size={16} />
            Documentation
          </button>

          <button
            className={
              activePage === "account" ? "active" : ""
            }
            onClick={() => setActivePage("account")}
          >
            <User size={16} />
            Account
          </button>
        </nav>

        <div className="header-actions">
          <button
            className="icon-button"
            title="Copy report"
            onClick={copyReport}
          >
            <Copy size={17} />
          </button>

          <button
            className="icon-button"
            title="Download code"
            onClick={downloadCode}
          >
            <Download size={17} />
          </button>

          <button
            className="icon-button"
            title="Settings"
            onClick={() =>
              setMessage(
                "Settings are not configured yet."
              )
            }
          >
            <Settings size={17} />
          </button>
        </div>
      </header>

      {/* REVIEW PAGE */}

      {activePage === "review" && (
        <main className="workspace">

          {/* EDITOR */}

          <section className="editor-section">
            <div className="panel-heading">
              <div>
                <div className="panel-title">
                  <FileCode2 size={19} />
                  <h2>Code Editor</h2>
                </div>

                <p>
                  Write, paste, or edit your source code.
                </p>
              </div>

              <span className="editor-status">
                <span />
                Ready
              </span>
            </div>

            <div className="editor-toolbar">
              <div className="file-tab">
                <Code2 size={15} />

                <span>
                  main.
                  {language === "javascript"
                    ? "js"
                    : language}
                </span>

                <span className="unsaved-dot" />
              </div>

              <select
                value={language}
                onChange={(event) =>
                  setLanguage(event.target.value)
                }
                className="language-select"
              >
                {languages.map((item) => (
                  <option value={item} key={item}>
                    {item.charAt(0).toUpperCase() +
                      item.slice(1)}
                  </option>
                ))}
              </select>
            </div>

            <div className="monaco-wrapper">
              <Editor
                height="100%"
                language={language}
                theme="vs-dark"
                value={code}
                onChange={(value) =>
                  setCode(value || "")
                }
                options={{
                  fontSize: 14,
                  minimap: { enabled: false },
                  automaticLayout: true,
                  scrollBeyondLastLine: false,
                  wordWrap: "on",
                  padding: { top: 18 },
                  lineNumbers: "on",
                  roundedSelection: true,
                  cursorBlinking: "smooth",
                  smoothScrolling: true,
                  tabSize: 2,
                }}
              />
            </div>

            <div className="editor-footer">
              <span>
                {code.split("\n").length} lines

                <span className="footer-separator">
                  ·
                </span>

                {code.length} characters
              </span>

              <span>UTF-8</span>
            </div>

            {/* EDITOR ACTIONS */}

            <div className="editor-actions">

              <button
                className="analyze-button"
                onClick={analyzeCode}
                disabled={loading || explainLoading}
              >
                {loading ? (
                  <RefreshCw
                    className="spin"
                    size={17}
                  />
                ) : (
                  <Play size={17} />
                )}

                {loading
                  ? "Analyzing..."
                  : "Analyze Code"}
              </button>

              <button
                className="secondary-button"
                onClick={fixCode}
                disabled={fixLoading || loading || explainLoading}
              >
                {fixLoading ? (
                  <RefreshCw
                    className="spin"
                    size={16}
                  />
                ) : (
                  <Pencil size={16} />
                )}

                {fixLoading
                  ? "Fixing..."
                  : "Fix Code"}
              </button>

              <button
                className="secondary-button"
                onClick={explainCode}
                disabled={explainLoading || loading}
              >
                {explainLoading ? (
                  <RefreshCw
                    className="spin"
                    size={16}
                  />
                ) : (
                  <MessageSquareText size={16} />
                )}

                {explainLoading
                  ? "Explaining..."
                  : "Explain Code"}
              </button>

            </div>

            {/* FIXED CODE */}

            {fixedCode && (
              <div className="fixed-code-panel">
                <div className="fixed-code-heading">
                  <h3>AI Code Fix Response</h3>

                  <button
                    className="close-button"
                    onClick={() => setFixedCode("")}
                    title="Close response"
                  >
                    <X size={17} />
                  </button>
                </div>

                <pre>{fixedCode}</pre>

                <p>
                  Review this response before changing your
                  original code. The backend may return an
                  explanation instead of corrected source
                  code.
                </p>
              </div>
            )}
          </section>

          {/* AI RESULTS */}

          <section className="results-section">
            <div className="panel-heading results-heading">
              <div>
                <div className="panel-title">
                  <Sparkles size={19} />
                  <h2>AI Analysis</h2>
                </div>

                <p>
                  Insights and recommendations for your code.
                </p>
              </div>

              <span className="ai-tag">
                AI POWERED
              </span>
            </div>

            <div className="results-scroll">
              {renderResults()}
            </div>
          </section>

        </main>
      )}

      {/* HISTORY PAGE */}

      {activePage === "history" && (
        <main className="simple-page">
          <div className="page-heading">
            <div>
              <h2>Review History</h2>
              <p>
                View your previously analyzed code.
              </p>
            </div>

            <button
              className="secondary-button"
              onClick={clearHistory}
            >
              <Trash2 size={16} />
              Clear All
            </button>
          </div>

          {historyItems.length === 0 ? (
            <div className="page-empty">
              <History size={35} />
              <h3>No review history yet</h3>
              <p>
                Your completed code reviews will appear here.
              </p>
            </div>
          ) : (
            <div className="history-list">
              {historyItems.map((item) => (
                <div
                  className="history-card"
                  key={item.id}
                >
                  <div className="history-card-icon">
                    <FileCode2 size={20} />
                  </div>

                  <div className="history-card-info">
                    <h3>
                      {item.language.toUpperCase()} Review
                    </h3>

                    <p>
                      {item.code.split("\n").length} lines
                      of code
                    </p>

                    <small>{item.date}</small>
                  </div>

                  <button
                    className="secondary-button"
                    onClick={() => loadHistory(item)}
                  >
                    View
                  </button>

                  <button
                    className="icon-button"
                    onClick={() =>
                      deleteHistory(item.id)
                    }
                    title="Delete review"
                  >
                    <Trash2 size={16} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </main>
      )}

      {/* DOCUMENTATION PAGE */}

      {activePage === "docs" && (
        <main className="simple-page">
          <div className="page-heading">
            <div>
              <h2>Documentation</h2>
              <p>Learn how to use DevPilot AI.</p>
            </div>
          </div>

          <div className="documentation-grid">
            <div className="documentation-card">
              <Code2 size={23} />

              <h3>1. Write Your Code</h3>

              <p>
                Enter your source code in the editor and
                choose the correct programming language.
              </p>
            </div>

            <div className="documentation-card">
              <Play size={23} />

              <h3>2. Analyze Code</h3>

              <p>
                Click Analyze Code to send your source code
                to the backend for review.
              </p>
            </div>

            <div className="documentation-card">
              <ShieldAlert size={23} />

              <h3>3. Security Analysis</h3>

              <p>
                Identify potential security risks such as
                hardcoded credentials, unsafe eval usage,
                SQL injection patterns, and XSS.
              </p>
            </div>

            <div className="documentation-card">
              <Sparkles size={23} />

              <h3>4. Review Results</h3>

              <p>
                Read static analysis findings, security
                findings, and AI-generated recommendations.
              </p>
            </div>

            <div className="documentation-card">
              <Pencil size={23} />

              <h3>5. Fix Code</h3>

              <p>
                Request an AI response for your code and
                review the suggestion before applying changes.
              </p>
            </div>

            <div className="documentation-card">
              <MessageSquareText size={23} />

              <h3>6. Explain Code</h3>

              <p>
                Get a beginner-friendly explanation of
                your source code, functions, variables,
                and programming concepts.
              </p>
            </div>
          </div>
        </main>
      )}

      {/* ACCOUNT PAGE */}

      {activePage === "account" && (
        <main className="simple-page">
          <div className="page-heading">
            <div>
              <h2>Account</h2>
              <p>
                DevPilot AI application information.
              </p>
            </div>
          </div>

          <div className="account-card">
            <div className="account-avatar">
              <User size={30} />
            </div>

            <h3>DevPilot AI User</h3>
            <p>Local development account</p>

            <div className="account-stat">
              <span>Total reviews</span>
              <strong>{historyItems.length}</strong>
            </div>

            <div className="account-stat">
              <span>Application status</span>
              <strong className="online-status">
                Local
              </strong>
            </div>
          </div>
        </main>
      )}

      {/* FOOTER */}

      <footer className="status-footer">
        <div>
          <span className="backend-indicator" />
          DevPilot AI

          <span className="footer-separator">
            ·
          </span>

          Local backend
        </div>

        <div>
          <Clock size={13} />
          {new Date().toLocaleTimeString()}
        </div>
      </footer>

      {/* MESSAGE BAR */}

      {message && (
        <div className="message-bar">
          <AlertCircle size={16} />

          <span>{message}</span>

          <button onClick={() => setMessage("")}>
            <X size={15} />
          </button>
        </div>
      )}

    </div>
  );
}

export default App;
