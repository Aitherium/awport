"""Allow ``python -m awport`` execution."""
from awport.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
