import argparse
import getpass
import sys

from .password_manager import PasswordManager


def _resolver(key_file: str, store_file: str) -> PasswordManager:
    return PasswordManager(key_file=key_file, store_file=store_file)


def _prompt_password(confirm: bool = False) -> str:
    while True:
        password = getpass.getpass("Password: ")
        if not password:
            print("Password cannot be empty.")
            continue

        if confirm:
            password_confirm = getpass.getpass("Confirm password: ")
            if password != password_confirm:
                print("Passwords do not match. Please try again.")
                continue

        return password


def handle_add(args) -> int:
    pm = _resolver(args.key_file, args.store_file)
    password = args.password or _prompt_password(confirm=True)
    return 0 if pm.add_password(args.identifier, password) else 1


def handle_get(args) -> int:
    pm = _resolver(args.key_file, args.store_file)
    password = pm.get_password(args.identifier)
    if password is None:
        return 1
    print(password)
    return 0


def handle_update(args) -> int:
    pm = _resolver(args.key_file, args.store_file)
    password = args.password or _prompt_password(confirm=True)
    return 0 if pm.update_password(args.identifier, password) else 1


def handle_list(args) -> int:
    pm = _resolver(args.key_file, args.store_file)
    identifiers = pm.list_identifiers()
    for identifier in identifiers:
        print(identifier)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-store",
        description="Encrypt, store, and retrieve passwords using Fernet."
    )
    parser.add_argument(
        "--key-file",
        default="secret.key",
        help="Path to the Fernet key file (default: %(default)s)"
    )
    parser.add_argument(
        "--store-file",
        default="passwords.json",
        help="Path to the encrypted password store (default: %(default)s)"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    add_parser = subparsers.add_parser("add", help="Add a new password")
    add_parser.add_argument("identifier", help="Unique identifier for the password")
    add_parser.add_argument(
        "--password",
        help="Password value (otherwise prompted securely)"
    )
    add_parser.set_defaults(func=handle_add)

    get_parser = subparsers.add_parser("get", help="Retrieve a password")
    get_parser.add_argument("identifier", help="Identifier to fetch")
    get_parser.set_defaults(func=handle_get)

    update_parser = subparsers.add_parser("update", help="Update an existing password")
    update_parser.add_argument("identifier", help="Identifier to update")
    update_parser.add_argument(
        "--password",
        help="New password value (otherwise prompted securely)"
    )
    update_parser.set_defaults(func=handle_update)

    list_parser = subparsers.add_parser("list", help="List stored identifiers")
    list_parser.set_defaults(func=handle_list)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

