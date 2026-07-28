"""
Step 1 (i): Create the Honeypot folder and dummy files.
Run this script once to create the fake folder with .txt, .jpg, .pdf files
that the monitoring script will watch.
"""
import os
import config

# Dummy content for honeypot files (recreatable / fake data)
DUMMY_TXT = """This is a fake document for the honeypot.
It looks like a real text file but is only used for ransomware detection.
You can add more lines or random content here.
"""
DUMMY_PDF_HEADER = b"%PDF-1.4 fake honeypot document\n%%EOF\n"  # Minimal valid-looking PDF header
DUMMY_JPG_HEADER = bytes([
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
]) + b"\x00" * 200  # Fake JPEG header + padding (not a real image, but looks like one to scanners)


def create_honeypot(force=False):
    """
    Create the honeypot folder and dummy files.
    If force=False, skips creating files that already exist.
    Returns (folder_path, list of created file paths).
    """
    folder = config.HONEYPOT_FOLDER
    os.makedirs(folder, exist_ok=True)

    files_to_create = [
        ("sample.txt", "txt", DUMMY_TXT.encode("utf-8")),
        ("document.pdf", "pdf", DUMMY_PDF_HEADER),
        ("image.jpg", "jpg", DUMMY_JPG_HEADER),
        ("readme.txt", "txt", b"Fake readme for honeypot.\n"),
        ("photo.jpg", "jpg", DUMMY_JPG_HEADER),
        ("report.pdf", "pdf", DUMMY_PDF_HEADER + b"\nFake report content.\n"),
    ]

    created = []
    for name, _, data in files_to_create:
        path = os.path.join(folder, name)
        if force or not os.path.exists(path):
            with open(path, "wb") as f:
                f.write(data)
            created.append(path)

    return folder, created


if __name__ == "__main__":
    folder, created = create_honeypot()
    print(f"✅ Honeypot folder: {folder}")
    if created:
        print(f"✅ Created {len(created)} file(s):")
        for p in created:
            print(f"  - {p}")
    else:
        print("ℹ️ All honeypot files already exist. Run with force=True to overwrite.")
    print("\n🚀 You can now run the monitoring script or the UI (ui.py).")
