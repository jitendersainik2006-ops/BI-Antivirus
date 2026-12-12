"""Small in-memory winreg substitute for isolated Windows registry tests."""


class FakeRegistry:
    HKEY_CURRENT_USER = "HKCU"
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x0002
    KEY_QUERY_VALUE = 0x0001
    KEY_CREATE_SUB_KEY = 0x0004
    KEY_ALL_ACCESS = 0xF003F
    REG_SZ = 1

    def __init__(self):
        self.values = {}
        self.denied = set()
        self.write_denied = set()
        self.fail_set = set()

    class Key:
        def __init__(self, registry, hive, path):
            self.registry, self.hive, self.path = registry, hive, path

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    @staticmethod
    def _key(hive, path):
        return hive, path.strip("\\")

    def _deny_if_needed(self, hive, path, access):
        if (hive, path.strip("\\")) in self.denied:
            raise PermissionError(5, "Access is denied")
        if access & self.KEY_SET_VALUE and (hive, path.strip("\\")) in self.write_denied:
            raise PermissionError(5, "Access is denied for registry writes")

    def OpenKey(self, hive, path, reserved=0, access=KEY_READ):
        self._deny_if_needed(hive, path, access)
        key = self._key(hive, path)
        if key not in self.values:
            raise FileNotFoundError(2, "The system cannot find the file specified")
        return self.Key(self, *key)

    def CreateKeyEx(self, hive, path, reserved=0, access=KEY_SET_VALUE | KEY_CREATE_SUB_KEY):
        self._deny_if_needed(hive, path, access)
        parts = path.strip("\\").split("\\")
        for end in range(1, len(parts) + 1):
            self.values.setdefault(self._key(hive, "\\".join(parts[:end])), {})
        return self.Key(self, *self._key(hive, path))

    def CreateKey(self, hive, path):
        return self.CreateKeyEx(hive, path, access=self.KEY_ALL_ACCESS)

    def SetValueEx(self, key, name, reserved, value_type, value):
        self._deny_if_needed(key.hive, key.path, self.KEY_SET_VALUE)
        if (key.hive, key.path, name) in self.fail_set:
            raise PermissionError(5, "Injected access denied while setting registry value")
        self.values[(key.hive, key.path)][name] = (value, value_type)

    def QueryValueEx(self, key, name):
        self._deny_if_needed(key.hive, key.path, self.KEY_QUERY_VALUE)
        try:
            return self.values[(key.hive, key.path)][name]
        except KeyError:
            raise FileNotFoundError(2, "The system cannot find the value specified")

    def EnumValue(self, key, index):
        items = list(self.values[(key.hive, key.path)].items())
        try:
            name, (value, value_type) = items[index]
            return name, value, value_type
        except IndexError:
            raise OSError(259, "No more data is available")

    def DeleteValue(self, key, name):
        self._deny_if_needed(key.hive, key.path, self.KEY_SET_VALUE)
        try:
            del self.values[(key.hive, key.path)][name]
        except KeyError:
            raise FileNotFoundError(2, "The system cannot find the value specified")

    def QueryInfoKey(self, key):
        prefix = key.path + "\\" if key.path else ""
        children = {
            path[len(prefix):].split("\\", 1)[0]
            for hive, path in self.values
            if hive == key.hive and path.startswith(prefix) and path != key.path
        }
        return len(children), len(self.values[(key.hive, key.path)]), 0

    def DeleteKey(self, hive, path):
        key = self._key(hive, path)
        self._deny_if_needed(hive, path, self.KEY_SET_VALUE)
        if key not in self.values:
            raise FileNotFoundError(2, "The system cannot find the file specified")
        prefix = key[1] + "\\"
        if any(h == hive and p.startswith(prefix) for h, p in self.values):
            raise OSError("Registry key has subkeys")
        if self.values[key]:
            raise OSError("Registry key has values")
        del self.values[key]
