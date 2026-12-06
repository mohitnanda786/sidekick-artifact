"""Django set-up shared by the CVE harnesses: one in-memory SQLite database per harness instance,
selected through a database router, so instances with different secrets (different existing users)
can live in one process, as the secret-differential oracle needs."""
import django
from django.conf import settings

N_DB = 8
_state = {"current": "default", "next": 0}


class Router:
    def db_for_read(self, model, **hints):
        return _state["current"]

    def db_for_write(self, model, **hints):
        return _state["current"]

    def allow_relation(self, a, b, **hints):
        return True

    def allow_migrate(self, db, app_label, **hints):
        return True


def setup():
    if settings.configured:
        return
    dbs = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
    for i in range(1, N_DB):
        dbs[f"db{i}"] = {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
    settings.configure(
        SECRET_KEY="sidekick-test", USE_TZ=True, DATABASES=dbs,
        DATABASE_ROUTERS=["realtargets._django_env.Router"],
        INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes"],
        # Django's own PBKDF2 hasher with fewer iterations, so a fuzzer can run many inputs;
        # the vulnerable/fixed code paths are unchanged (see paper).
        PASSWORD_HASHERS=["realtargets._django_env.FastPBKDF2"],
    )
    django.setup()
    from django.core.management import call_command
    for alias in dbs:
        call_command("migrate", database=alias, verbosity=0, interactive=False)


def claim():
    """Return a database alias of its own for a new harness instance."""
    names = ["default"] + [f"db{i}" for i in range(1, N_DB)]
    alias = names[_state["next"] % N_DB]
    _state["next"] += 1
    return alias


def use(alias):
    _state["current"] = alias


setup()
from django.contrib.auth.hashers import PBKDF2PasswordHasher  # noqa: E402


class FastPBKDF2(PBKDF2PasswordHasher):
    iterations = 20_000
