from .env import load_project_env
from .cli import main


if __name__ == "__main__":
    load_project_env()
    raise SystemExit(main())
