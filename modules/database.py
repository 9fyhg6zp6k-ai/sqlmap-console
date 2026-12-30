from modules.base import BaseModule, ModuleError


class DatabaseModule(BaseModule):
    name = "database"
    description = (
        "Configure back-end DBMS hints. Does not perform dumping or destructive "
        "operations; those remain disabled by default per this console's safety policy."
    )
    option_names = ["DBMS"]

    def validate(self) -> list[str]:
        return []

    def run(self):
        dbms = self.config.get("DBMS")
        if dbms:
            self.output.success(f"DBMS forced to: {dbms}")
        else:
            self.output.info("DBMS not forced; sqlmap will attempt to fingerprint it automatically.")
