"""ASCII banner and version/status banners for SQLMAP CONSOLE."""

LOGO = r"""
███████╗ ██████╗ ██╗     ███╗   ███╗ █████╗ ██████╗
██╔════╝██╔═══██╗██║     ████╗ ████║██╔══██╗██╔══██╗
███████╗██║   ██║██║     ██╔████╔██║███████║██████╔╝
╚════██║██║   ██║██║     ██║╚██╔╝██║██╔══██║██╔═══╝
███████║╚██████╔╝███████╗██║ ╚═╝ ██║██║  ██║██║
╚══════╝ ╚═════╝ ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝
"""

SUBTITLE = "SQLMAP CONSOLE"

TAGLINE = "Interactive operator console for SQLmap -- for authorized testing only"


def render(colorizer) -> str:
    lines = []
    lines.append(colorizer.brand(LOGO))
    lines.append(colorizer.title(f"  {SUBTITLE}"))
    lines.append(colorizer.dim(f"  {TAGLINE}"))
    lines.append("")
    return "\n".join(lines)
