import nox


@nox.session
def tests(session):
    session.install(".[tests]")
    session.run("pytest", "-m", "not integration and not functional", "--cov=saltext.wazuh", *session.posargs)


@nox.session
def lint(session):
    session.install("ruff")
    session.run("ruff", "check", "--select", "E4,E7,E9,F", "src", "tests")


@nox.session
def build(session):
    session.install("build", "twine")
    session.run("python", "-m", "build")
    session.run("python", "-m", "twine", "check", "dist/*")
