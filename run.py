"""Start SecureShop:  python run.py

Options:
  --port 5000      port to listen on
  --https          use a self-signed certificate (to show the Secure cookie flag)
  --reset-db       delete the database and create fresh demo data
  --db PATH        use another database file (the tests use this)
  --prod           turn off dev pages (/dev/inbox)
The server always listens on 127.0.0.1 (this computer only).
"""
import argparse
import os
import sys

HOST = "127.0.0.1"


def main():
    parser = argparse.ArgumentParser(description="Run SecureShop")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--https", action="store_true")
    parser.add_argument("--reset-db", action="store_true")
    parser.add_argument("--db")
    parser.add_argument("--prod", action="store_true")
    args = parser.parse_args()

    # This launcher is for local development, so dev pages are on unless --prod.
    os.environ["SECURESHOP_ENV"] = "prod" if args.prod else os.environ.get("SECURESHOP_ENV", "dev")
    if args.db:
        os.environ["SECURESHOP_DB"] = args.db
    if args.https:
        os.environ["SECURESHOP_HTTPS"] = "1"

    from secureshop import create_app
    from secureshop.security.naive import check_bind_host

    app = create_app(reset_db=args.reset_db)
    topics = app.config["NAIVE_TOPICS"]
    check_bind_host(HOST, topics)

    scheme = "https" if args.https else "http"
    print(f"\nSecureShop running at {scheme}://{HOST}:{args.port}  (mode: {app.config['ENV_NAME']})")
    if topics:
        print(f"WARNING: NAIVE (vulnerable) mode for: {', '.join(sorted(topics))}. Local testing only!")
    sys.stdout.flush()

    # debug=False: the Werkzeug debugger would let anyone run code.
    app.run(host=HOST, port=args.port, debug=False,
            ssl_context="adhoc" if args.https else None)


if __name__ == "__main__":
    main()
