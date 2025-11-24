# Creator: Felix
import datetime as dt

from secwatch.parser import AccessLogParser


def test_parse_combined_log_line():
    parser = AccessLogParser()
    line = (
        '1.2.3.4 - - [10/Oct/2023:13:55:36 +0000] '
        '"GET /index.html HTTP/1.1" 200 123 "-" "curl/7.81.0"'
    )
    entry = parser.parse(line)
    assert entry
    assert entry["ip"] == "1.2.3.4"
    assert entry["status"] == 200
    assert entry["request"] == "GET /index.html HTTP/1.1"
    assert isinstance(entry["timestamp"], dt.datetime)
