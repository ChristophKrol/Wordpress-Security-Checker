"""vullink-checker token new <name>   create a client token (shown once) and its configuration line
vullink-checker serve [--host --port] run the API (default 127.0.0.1:8002)"""
import argparse
import logging
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="vullink-checker")
    sub = parser.add_subparsers(dest="command", required=True)
    t = sub.add_parser("token", help="manage client tokens")
    t.add_argument("action", choices=["new"])
    t.add_argument("name", help="client name, e.g. the MainWP Dashboard's host")
    s = sub.add_parser("serve", help="run the API")
    s.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1: only this machine)")
    s.add_argument("--port", type=int, default=8002)
    args = parser.parse_args(argv)

    if args.command == "token":
        from .auth import new_token
        if not args.name.replace("-", "").replace(".", "").replace("_", "").isalnum():
            print("name: letters, digits, '.', '-', '_' only", file=sys.stderr)
            return 2
        token, digest = new_token()
        print(f"Token for {args.name} (shown only now, store it in the client):\n\n  {token}\n")
        print("Add this entry to CHECKER_TOKENS (comma-separated) on the server:\n")
        print(f"  {args.name}:{digest}")
        return 0

    import uvicorn
    from .app import create_app
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    uvicorn.run(create_app(), host=args.host, port=args.port, proxy_headers=True, server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
