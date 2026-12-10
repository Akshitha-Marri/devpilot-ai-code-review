
# DevPilot AI — Intelligent Code Review Platform

An AI-powered code review platform that combines static code analysis, security vulnerability detection, and AI-driven code explanations and improvement suggestions — powered by a locally running LLM.

## Overview

DevPilot AI helps developers identify potential code quality issues, detect common security vulnerabilities, understand unfamiliar code, and generate improved code suggestions.

The platform combines traditional static analysis and pattern-based security scanning with a locally hosted AI model to provide a comprehensive code review experience.

**Key highlight:** AI-powered code review using Ollama without requiring a paid external AI API.

## Screenshots

### 1. Main Dashboard

![DevPilot Main Dashboard](screenshots/Main%20Dashboard.jpeg)

### 2. Code Review Report

![Code Review Report](screenshots/Code%20Review%20Report.jpeg)

### 3. Security Analysis

![Security Analysis](screenshots/Security%20Analysis.jpeg)

### 4. AI Code Explanation

![AI Code Explanation](screenshots/AI%20Explanation.jpeg)

### 5. Review History

![Review History](screenshots/Review%20History.jpeg)

---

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
- Cross-Site Request Forgery (CSRF).
- Security header misconfigurations.
- Insecure TLS configurations.
- Rate-limiting misconfigurations.
- File upload security issues.
- Prototype pollution.
- Regular Expression Denial of Service (ReDoS).
- Sensitive information exposure.
- Other common application security misconfigurations.

Security findings are pattern-based and should be manually verified before being treated as confirmed vulnerabilities.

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
- Copy and download report functionality.

---

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React |
| Build Tool | Vite |
| Backend | Python, FastAPI |
| AI Integration | Ollama |
| Local AI Model | Qwen 2.5 Coder 3B |
| Code Editor | Monaco Editor |
| Data Validation | Pydantic |
| HTTP Client | Requests |
| Testing | Pytest |
| API Communication | REST API |
| Version Control | Git and GitHub |

---

## Architecture

```text
                 Developer
                     |
                     v
             React Frontend
              (Vite + UI)
                     |
                     v
              Monaco Editor
                     |
                     v
              FastAPI Backend
                     |
          +----------+----------+
          |          |          |
          v          v          v
       Static     Security    AI Review
      Analyzer    Analyzer    (Ollama)
          |          |          |
          |          |          v
          |          |      Qwen 2.5
          |          |      Coder 3B
          |          |          |
          +----------+----------+
                     |
                     v
              Combined Report
                     |
                     v
              React Frontend
                     |
          +----------+----------+
          |          |          |
          v          v          v
        Review      Fix      Explain
                     |
                     v
               Review History
```

---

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

---

## Project Structure

```text
devpilot-ai-code-review/
|
|-- backend/
|   |
|   |-- app/
|   |   |-- __init__.py
|   |   |-- main.py
|   |   |-- analyzer.py
|   |   |-- security_analyzer.py
|   |   |-- auth_security_analyzer.py
|   |   |-- ai_reviewer.py
|   |   |-- schemas.py
|   |
|   |-- tests/
|   |-- requirements.txt
|   |-- eslint.config.mjs
|   |-- package.json
|   |-- package-lock.json
|   |-- .gitignore
|
|-- frontend/
|   |
|   |-- public/
|   |-- src/
|   |   |-- assets/
|   |   |-- App.jsx
|   |   |-- App.css
|   |   |-- index.css
|   |   |-- main.jsx
|   |
|   |-- package.json
|   |-- package-lock.json
|   |-- vite.config.js
|   |-- index.html
|   |-- .gitignore
|
|-- screenshots/
|   |-- Main Dashboard.jpeg
|   |-- Code Review Report.jpeg
|   |-- Security Analysis.jpeg
|   |-- AI Explanation.jpeg
|   |-- Review History.jpeg
|
|-- .gitignore
|-- README.md
```

---

## Installation and Setup

### Prerequisites

Install the following:

- Python 3.10 or later
- Node.js and npm
- Ollama
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/Akshitha-Marri/devpilot-ai-code-review.git

cd devpilot-ai-code-review
```

### 2. Set Up the Backend

Navigate to the backend directory:

```powershell
cd backend
```

Create a Python virtual environment:

```powershell
python -m venv venv
```

Activate the environment on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install the required Python dependencies:

```bash
python -m pip install -r requirements.txt
```

### 3. Set Up Ollama

Install Ollama from:

https://ollama.com/

Download the local coding model:

```bash
ollama pull qwen2.5-coder:3b
```

Ensure Ollama is running locally.

The backend communicates with Ollama using:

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

Open another terminal and navigate to the frontend directory:

```powershell
cd frontend
```

Install frontend dependencies:

```bash
npm install
```

Start the development server:

```bash
npm run dev
```

Frontend URL:

```text
http://localhost:5173
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Root endpoint |
| GET | `/api/health` | Backend health check |
| POST | `/api/review` | Analyze and review code |
| POST | `/api/fix` | Generate code improvement suggestions |
| POST | `/api/explain` | Explain submitted code |

Interactive API documentation is available at:

http://127.0.0.1:8000/docs

---

## Running Tests

Navigate to the backend directory and activate the virtual environment.

Run:

```bash
python -m pytest -q
```

### Test Results

**Latest recorded full test result during development:**

- 340 tests passed.
- Backend API tests included.
- Static analysis and security analyzer tests included.
- Authentication and authorization security tests included.

---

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

---

## Security and Privacy

- AI inference is performed using a locally hosted Ollama model.
- The application does not require a paid OpenAI API key.
- Security detection relies on source-code patterns and is not a substitute for a professional security audit.
- Review generated code changes before using them.
- Do not submit real passwords, API keys, or confidential source code to an environment you do not control.
- Environment variables and private configuration files are excluded from the Git repository.

---

## Future Enhancements

Potential future improvements include:

- More advanced AI review accuracy.
- Improved security finding explanations.
- Better AI-generated code fixes.
- Exportable review reports.
- GitHub repository integration.
- Expanded programming language analysis.
- Automated code quality reporting.
- More comprehensive static analysis.

---

## Author

**Akshitha Marri**

GitHub: https://github.com/Akshitha-Marri

Project Repository:

https://github.com/Akshitha-Marri/devpilot-ai-code-review

---

## License

This project is currently provided without an explicit open-source license. All rights remain with the author unless a license is added.

---

**DevPilot AI — Intelligent Code Review Platform**

*Write better code. Detect vulnerabilities. Understand your code.*
