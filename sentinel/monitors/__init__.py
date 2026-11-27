from sentinel.monitors.fim import FileIntegrityMonitor
from sentinel.monitors.ids import NetworkIDS
from sentinel.monitors.logwatch import LogWatcher
from sentinel.monitors.netconn import NetworkMonitor
from sentinel.monitors.process import ProcessMonitor
from sentinel.monitors.yaramon import YaraMonitor

REGISTRY = {
    "fim": FileIntegrityMonitor,
    "process": ProcessMonitor,
    "network": NetworkMonitor,
    "logwatch": LogWatcher,
    "yara": YaraMonitor,
    "ids": NetworkIDS,
}
