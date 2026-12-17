"""In-memory authenticated session state and MLS classification constants."""
from dataclasses import dataclass

CLASS_NAMES = {
    0: "PUBLIC",
    1: "CONFIDENTIAL",
    2: "SECRET",
    3: "TOP SECRET",
}

CLASS_COLORS = {
    0: ("#1b7f3b", "PUBLIC"),
    1: ("#b36b00", "CONFIDENTIAL"),
    2: ("#b3261e", "SECRET"),
    3: ("#5b1a6e", "TOP SECRET"),
}


@dataclass
class Session:
    user_id: int = 0
    username: str = ""
    role: str = ""
    clearance: int = 0

    def clear(self) -> None:
        self.user_id = 0
        self.username = ""
        self.role = ""
        self.clearance = 0

    @property
    def clearance_name(self) -> str:
        return CLASS_NAMES.get(self.clearance, str(self.clearance))
