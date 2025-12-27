class LogNormalizer:
    def __init__(self, raw_log: dict):
        self.log = raw_log

    def get_process_name(self):
        return str(self.log.get("Process Name (Image)", "")).lower()

    def get_process_path(self):
        return str(self.log.get("Process Path", "")).lower()

    def get_parent_process(self):
        return str(self.log.get("Parent Process Name", "")).lower()

    def get_command_line(self):
        return str(self.log.get("Command Line", "")).lower()

    def get_integrity_level(self):
        return str(self.log.get("User / Integrity Level", "")).lower()


class IOCExtractor:
    def __init__(self, normalizer: LogNormalizer):
        self.normalizer = normalizer

    def extract_iocs(self):
        return {
            "process_name": self.normalizer.get_process_name(),
            "process_path": self.normalizer.get_process_path(),
            "parent_process": self.normalizer.get_parent_process(),
            "command_line": self.normalizer.get_command_line(),
            "integrity_level": self.normalizer.get_integrity_level()
        }


class BehaviorRuleEngine:
    TRUSTED_PARENTS = {
        "explorer.exe", "services.exe", "svchost.exe", "wininit.exe"
    }

    STANDARD_PATHS = ("c:\\windows", "c:\\program files")
    SUSPICIOUS_CMD_FLAGS = ("-enc", "-encodedcommand", "-nop", "-hidden")

    def __init__(self, iocs: dict):
        self.iocs = iocs
        self.features = {
            "non_standard_exe_execution": 0,
            "abnormal_parent_process": 0,
            "suspicious_command_line": 0,
            "high_integrity_execution": 0
        }

    def rule_exe_location(self):
        name = self.iocs["process_name"]
        path = self.iocs["process_path"]
        if name.endswith(".exe") and path and not path.startswith(self.STANDARD_PATHS):
            self.features["non_standard_exe_execution"] = 1

    def rule_parent_process(self):
        parent = self.iocs["parent_process"]
        if parent and parent not in self.TRUSTED_PARENTS:
            self.features["abnormal_parent_process"] = 1

    def rule_command_line(self):
        cmd = self.iocs["command_line"]
        if any(flag in cmd for flag in self.SUSPICIOUS_CMD_FLAGS):
            self.features["suspicious_command_line"] = 1

    def rule_integrity_level(self):
        if "system" in self.iocs["integrity_level"]:
            self.features["high_integrity_execution"] = 1

    def generate_feature_vector(self):
        self.rule_exe_location()
        self.rule_parent_process()
        self.rule_command_line()
        self.rule_integrity_level()
        return self.features


def generate_ml_features(log_row: dict):
    normalizer = LogNormalizer(log_row)
    iocs = IOCExtractor(normalizer).extract_iocs()
    rule_engine = BehaviorRuleEngine(iocs)
    return rule_engine.generate_feature_vector()
