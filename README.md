# DevPilot AI — Intelligent Code Review Platform

An AI-powered code review platform that combines static code analysis, security vulnerability detection, and AI-driven code explanations and improvement suggestions — powered by a locally running LLM.

## Overview

DevPilot AI helps developers identify potential code quality issues, detect common security vulnerabilities, understand unfamiliar code, and generate improved code suggestions.

The platform combines traditional static analysis and pattern-based security scanning with a locally hosted AI model to provide a comprehensive code review experience.

**Key highlight:** AI-powered code review using Ollama without requiring a paid external AI API.

## Key Features

### 1. Static Code Analysis
- Identifies common programming and code quality issues.
- Detects coding convention violations.
- Highlights unused imports and missing documentation.
- Provides line-specific findings where available.

### 2. Security Vulnerability Detection
Detects potentially unsafe code patterns, including:

- Hardcoded credentials and exposed secrets.
- SQL injection.
- Cross-Site Scripting (XSS).
- Unsafe `eval()` usage.
- Command injection.
- Path traversal.
- Server-Side Request Forgery (SSRF).
- Open redirects.
- Insecure cookie configurations.
- JWT security weaknesses.
- Insecure deserialization.
- XML External Entity (XXE) vulnerabilities.
- Server-Side Template Injection (SSTI).
- Authentication and authorization weaknesses.
- Other common application security misconfigurations.

Security findings are pattern-based and should be manually verified.

### 3. AI-Powered Code Review
- Generates structured code review reports.
- Identifies potential edge cases.
- Suggests code quality improvements.
- Evaluates readability, maintainability, and reliability.

### 4. AI Code Fix
- Generates suggested improvements to submitted code.
- Helps address detected issues.
- Encourages safer coding practices.
- Allows developers to review suggested changes before applying them.

### 5. AI Code Explanation
- Explains code in beginner-friendly language.
- Describes functions, variables, and programming concepts.
- Provides step-by-step explanations and examples.

### 6. Review History
- Maintains previous code review results.
- Provides access to saved review reports.
- Uses browser local storage for review history.

### 7. Developer Interface
- Monaco code editor.
- Dark-themed interface.
- Programming language selection.
- Dedicated Review, History, Documentation, and Account sections.
- Report viewing and code-related actions.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React |
| Build Tool | Vite |
| Backend | Python, FastAPI |
| AI Integration | Ollama |
| Local AI Model | Qwen 2.5 Coder 3B |
| Code Editor | Monaco Editor |
| Testing | Pytest |
| API Communication | REST API |

## Architecture

```text
             Developer
                 |
                 v
        React Frontend
          (Vite + UI)
                 |
                 v
          FastAPI Backend
                 |
        +--------+--------+
        |        |        |
        v        v        v
      Static  Security   AI Review
     Analyzer Analyzer  (Ollama)
        |        |        |
        +--------+--------+
                 |
                 v
          Combined Report
                 |
                 v
          React Frontend
                 |
                 v
       Review / Fix / Explain
```

## Supported Languages

The application provides language selection for:

- Python
- JavaScript
- TypeScript
- Java
- C
- C++
- C#
- HTML
- CSS
- PHP
- Ruby
- Go
- Rust
- SQL
- Bash

Analyzer coverage varies by language and feature. Not every language has identical static-analysis and security-detection support.

## Project Structure

```text
ai-code-review-platform/
|
|-- backend/
|   |-- app/
|   |   |-- main.py
|   |   |-- analyzer.py
|   |   |-- security_analyzer.py
|   |   |-- ai_reviewer.py
|   |   |-- schemas.py
|   |
|   |-- tests/
|   |-- venv/
|   |-- requirements.txt
|
|-- frontend/
|   |-- src/
|   |-- public/
|   |-- package.json
|   |-- index.html
|   |-- dist/
|
|-- README.md
```

## Installation and Setup

### Prerequisites

Install the following:

- Python
- Node.js and npm
- Ollama
- Git (optional)

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
cd ai-code-review-platform
```

Replace `YOUR_REPOSITORY_URL` with your actual repository URL.

### 2. Set Up the Backend

```powershell
cd backend

python -m venv venv

.\venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

### 3. Set Up Ollama

Install Ollama and download the local coding model:

```bash
ollama pull qwen2.5-coder:3b
```

Ensure Ollama is running locally.

The backend uses:

```text
http://localhost:11434/api/generate
```

### 4. Start the Backend

From the backend directory:

```bash
python -m uvicorn app.main:app --reload
```

Backend URL:

```text
http://127.0.0.1:8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

### 5. Set Up the Frontend

Open another terminal:

```powershell
cd frontend

npm install

npm run dev
```

Frontend URL:

```text
http://localhost:5173
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Root endpoint |
| GET | `/api/health` | Backend health check |
| POST | `/api/review` | Analyze and review code |
| POST | `/api/fix` | Generate code improvement suggestions |
| POST | `/api/explain` | Explain submitted code |

## Running Tests

Navigate to the backend directory and activate the virtual environment.

Run:

```bash
python -m pytest -q
```

The latest full test result recorded during development was:

**340 tests passed.**

## Production Build

To generate a production frontend build:

```bash
cd frontend

npm run build
```

The production files are generated in:

```text
frontend/dist/
```

## Security and Privacy

- AI inference is performed using a locally hosted Ollama model.
- The application does not require a paid OpenAI API key.
- Security detection relies on source-code patterns and is not a substitute for a professional security audit.
- Review generated code changes before using them.
- Do not submit real passwords, API keys, or confidential source code to an environment you do not control.

## Future Enhancements

Potential future improvements include:

- More advanced AI review accuracy.
- Improved security finding explanations.
- Better AI-generated code fixes.
- Exportable review reports.
- GitHub repository integration.
- Expanded programming language analysis.
- Automated code quality reporting.

## Author

Developed as an AI-powered software engineering project to explore:

- Artificial Intelligence
- Static Code Analysis
- Application Security
- Backend API Development
- Frontend Engineering
- Large Language Model Integration

---

**DevPilot AI — Intelligent Code Review Platform**

*Write better code. Detect vulnerabilities. Understand your code.*