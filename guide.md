# SecureVault — Lab Running Guide

## Run it (machine already set up)

The virtual environment, `.env` and demo data are already in place, so just start the server:

```bash
cd ~/securevault
.venv/bin/python run.py
```

Open <http://127.0.0.1:5000> and sign in with a demo account:

| Username | Password            | Role                         |
|----------|---------------------|------------------------------|
| admin    | `Control-Room#2026` | Admin                        |
| alice    | `Wonderland#2026`   | User (owns the sample files) |
| bob      | `Builder#Bridge42`  | User (files shared with him) |

Press `Ctrl+C` in the terminal to stop the server.

> These are local demo accounts only. Do not reuse these passwords anywhere else.

## Useful commands (run from `~/securevault`)

```bash
.venv/bin/python -m pytest                    # run the 122 tests
.venv/bin/python scripts/tamper_demo.py       # list files and their ids
.venv/bin/python scripts/tamper_demo.py <id>  # flip one bit to demo an integrity failure (run again to restore)
```

## Start fresh with clean demo data

```bash
rm -f instance/securevault.db storage/*.enc
.venv/bin/flask --app run seed-demo
.venv/bin/python run.py
```

## On a different computer (e.g. after cloning the repo)

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # then put a random value in SECRET_KEY
```

Generate a `SECRET_KEY` with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

`seed-demo` creates random passwords unless they are set in `.env`. To get the same
passwords as in the table above, add these lines to `.env` before seeding:

```
SECUREVAULT_DEMO_ADMIN_PASSWORD=Control-Room#2026
SECUREVAULT_DEMO_ALICE_PASSWORD=Wonderland#2026
SECUREVAULT_DEMO_BOB_PASSWORD=Builder#Bridge42
```

Then:

```bash
flask --app run seed-demo
python run.py
```

## Note

If you restart the server while still signed in, the app asks you to re-enter your password
on an **Unlock vault** page. That is expected: private keys are only kept in server memory.
