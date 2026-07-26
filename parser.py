#!/usr/bin/env python3
import argparse
import json
import sys
import xml.etree.ElementTree as ET

FIELDS = [
    "EventID",
    "UtcTime",
    "Image",
    "CommandLine",
    "User",
    "IntegrityLevel",
    "ParentImage",
    "ParentCommandLine",
    "Computer",
    "Hashes",
]


def strip_ns(tag):
    return tag.split("}", 1)[1] if "}" in tag else tag


def parse_event(event_elem):
    result = {field: None for field in FIELDS}

    for child in event_elem:
        tag = strip_ns(child.tag)

        if tag == "System":
            for sys_child in child:
                sys_tag = strip_ns(sys_child.tag)
                if sys_tag == "EventID":
                    result["EventID"] = sys_child.text
                elif sys_tag == "Computer":
                    result["Computer"] = sys_child.text

        elif tag == "EventData":
            for data in child:
                name = data.get("Name")
                if name in result:
                    result[name] = data.text

    return result


def parse_file(path):
    tree = ET.parse(path)
    root = tree.getroot()
    root_tag = strip_ns(root.tag)

    if root_tag == "Event":
        return parse_event(root)

    events = [parse_event(child) for child in root if strip_ns(child.tag) == "Event"]
    return events


def matches_filters(event, image=None, user=None, integrity_level=None, commandline=None):
    if image is not None:
        if event.get("Image") is None or image.lower() not in event["Image"].lower():
            return False
    if user is not None:
        if event.get("User") is None or user.lower() != event["User"].lower():
            return False
    if integrity_level is not None:
        if event.get("IntegrityLevel") != integrity_level:
            return False
    if commandline is not None:
        if event.get("CommandLine") is None or commandline.lower() not in event["CommandLine"].lower():
            return False
    return True


def apply_filters(result, image=None, user=None, integrity_level=None, commandline=None):
    if image is None and user is None and integrity_level is None and commandline is None:
        return result

    if isinstance(result, dict):
        return result if matches_filters(result, image, user, integrity_level, commandline) else None

    return [e for e in result if matches_filters(e, image, user, integrity_level, commandline)]


def build_parser():
    parser = argparse.ArgumentParser(
        prog="parser.py",
        description="Parse Sysmon Event ID 1 (Process Creation) XML and print extracted fields as JSON.",
    )
    parser.add_argument("path", help="Path to Sysmon XML file (single <Event> or <Events> root)")
    parser.add_argument(
        "-i", "--image", metavar="SUBSTRING",
        help="Only include events whose Image path contains SUBSTRING (case-insensitive)",
    )
    parser.add_argument(
        "-u", "--user", metavar="USER",
        help="Only include events whose User matches USER exactly (case-insensitive)",
    )
    parser.add_argument(
        "--integrity-level", metavar="LEVEL", dest="integrity_level",
        choices=["High", "Medium", "Low", "System"],
        help="Only include events with this exact IntegrityLevel",
    )
    parser.add_argument(
        "-c", "--commandline", metavar="SUBSTRING",
        help="Only include events whose CommandLine contains SUBSTRING (case-insensitive)",
    )
    return parser


def main():
    args = build_parser().parse_args()

    try:
        result = parse_file(args.path)
    except ET.ParseError as e:
        print(f"Error: failed to parse XML: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError:
        print(f"Error: file not found: {args.path}", file=sys.stderr)
        sys.exit(1)

    result = apply_filters(
        result,
        image=args.image,
        user=args.user,
        integrity_level=args.integrity_level,
        commandline=args.commandline,
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
