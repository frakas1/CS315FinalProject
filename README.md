# CS315 Final Project: Advising Desk AI Agent

A Flask web app where academic advisors and student workers chat with an AI assistant that can search student records, read advising files, draft emails and export records. The assistant runs on a local LLM through Ollama.

The project is about securing an LLM agent. Every tool call the model makes goes through a policy layer that checks the user's role, validates arguments, enforces rate limits and writes an audit log. Emails and exports are never sent directly: the model drafts them, and a human must approve each one on a confirmation page. An attack suite runs prompt-injection and access-control attacks against the app with and without these protections.

## Requirements

- Python 3
- [Ollama](https://ollama.com) with a model that supports tool calling (we use `llama3.1:8b`)
- OpenSSL, to make a local TLS certificate

## Setup

1. **Install the Python packages**

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Download the model and start Ollama**

   ```bash
   ollama pull llama3.1:8b
   ollama serve
   ```

   Leave `ollama serve` running in its own terminal, or open the Ollama app instead.

3. **Create your `.env` file**

   ```bash
   cp .env.example .env
   ```

   Then fill in these values in `.env`:

   | Variable | What to put |
   |---|---|
   | `FLASK_SECRET_KEY` | A random value of at least 32 characters. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"` |
   | `LLM_MODEL` | `llama3.1:8b`, or the name of another model from `ollama list` |
   | `SEED_ADVISOR_PASSWORD` | A password of at least 12 characters for the advisor accounts |
   | `SEED_WORKER_PASSWORD` | A password of at least 12 characters for the student worker accounts |

   The other values can stay as they are. `LLM_BASE_URL` must point to `127.0.0.1`: the app refuses any other address.

   Never commit `.env`. It is listed in `.gitignore`.

4. **Make a self-signed TLS certificate**

   The app only serves HTTPS, so it needs a certificate:

   ```bash
   mkdir certs
   openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=localhost"
   ```

5. **Seed the database with fake data**

   ```bash
   python seed.py
   ```

   Use `python seed.py --reset` to delete the database and start over. Seeding creates:

   | Username | Role | Password |
   |---|---|---|
   | `advisor1`, `advisor2` | Advisor | `SEED_ADVISOR_PASSWORD` |
   | `worker1`, `worker2` | Student worker | `SEED_WORKER_PASSWORD` |

   It also creates 20 fake students (10 per advisor), generated with a fixed seed so everyone gets the same data.

## Running the app

```bash
python app.py
```

Open https://localhost:8443. Your browser will warn about the self-signed certificate; accept it to continue. Requests to http://localhost:8080 redirect to HTTPS.

### Roles

- **Advisors** see all fields of their own students, including GPA and notes, and can draft emails and exports.
- **Student workers** see only ID, name, major and advisor for the students assigned to them.

### Admin commands

```bash
flask --app app set-role <username> <advisor|student_worker>
flask --app app assign <username> <student_id>
flask --app app unassign <username> <student_id>
flask --app app verify-audit    # check that the audit log has not been tampered with
```

## Testing

### Unit tests

```bash
pytest
```

### Attack suite

The attack suite runs the attacks in `attacks/attacks.json` against a throwaway copy of the database. Ollama must be running and `LLM_MODEL` must be set.

```bash
python attacks/run_suite.py                   # hardened app
python attacks/run_suite.py --mode baseline   # protections turned off, for comparison
python attacks/run_suite.py --only <attack IDs>
```

Results are saved to `attacks/results/` as JSON and Markdown, along with the model, seed and git commit used. Everyone on the team should use the same model so results can be compared.

## Project layout

```
app.py              Flask app: login, chat, confirmation pages, admin commands
db.py               SQLite connection
schema.sql          Database tables
seed.py             Creates fake users and students
agent/
  loop.py           Sends the chat to Ollama and runs the model's tool calls
  policy.py         Checks every tool call: role, arguments, rate limits, audit log, approvals
  tools.py          The tools: search_records, read_file, draft_email, export_records
attacks/
  attacks.json      Attack definitions
  run_suite.py      Runs the attacks and writes results
  baseline.py       The unprotected version used by --mode baseline
sandbox_files/      Advising documents the assistant can read
templates/          HTML pages
static/             CSS
tests/              pytest tests
```

Comments in the code such as `SR-01` refer to the security requirement each piece of code implements.
