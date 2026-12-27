import math
import re                                # built-in: fast pattern search (regular expressions)
import hashlib                           # built-in: makes SHA-256 fingerprints
import os                                # built-in: builds the path to known_hashes.txt
import json                              # built-in: reads MalwareBazaar's answer
import urllib.request                    # built-in: sends the hash to MalwareBazaar
import urllib.parse                      # built-in: packs the hash into a web form
import zipfile                           # built-in: reads the files inside a zip
import io                                # built-in: lets zipfile read bytes in memory
import zlib                              # built-in: unpacks the compressed parts of a PDF
import base64                            # built-in: decodes hidden text in web pages
import html                              # built-in: turns codes like '&amp;' back into letters
import time                              # built-in: stops reading a page that takes too long
from ml_check import checkMachineLearning   # Check 13: the EMBER2024 model

#Score cutoffs for each verdict. The page reads "level" from analyzeFile, so
#these are the only place the cutoffs live.
DANGER_SCORE = 50        # this many points or more = "danger"
SUSPICIOUS_SCORE = 25    # this many points or more = "suspicious", below = "safe"

#Combine every reason's points into one score from 0 to 100 ("noisy-OR").
#Each reason's points are treated as a chance that the file is malware, so the
#chance it's safe is what's left after every reason: (1 - p1) * (1 - p2) * ...
#Ex: points [60, 30] give 100 * (1 - 0.4 * 0.7) = 72, not 90.
#Why not just add them up? Adding counts reasons that describe the same trick
#twice, and lets lots of small warnings (10 + 10 + 10...) pile up into a scary
#score. Here each extra reason still raises the score, but by less and less, and
#the score can never go over 100.
def combineScores(pointsList):
    chanceSafe = 1.0
    for points in pointsList:
        points = max(0, min(points, 100))    # keep each one between 0 and 100
        chanceSafe *= 1 - points / 100
    return round(100 * (1 - chanceSafe))

#Turn a score (0-100) into a verdict level: "danger", "suspicious", or "safe".
def scoreToLevel(score):
    if score >= DANGER_SCORE:
        return "danger"
    elif score >= SUSPICIOUS_SCORE:
        return "suspicious"
    return "safe"

#Limits for looking inside zips, so a sneaky or huge zip can't freeze the app.
#All of them are shared by the whole scan (the zip, the zips inside it, and so on).
MAX_ZIP_DEPTH = 3                        # zip inside zip inside zip: stop going deeper
MAX_INNER_FILES = 100                    # most files inside zips we'll check per scan
MAX_INNER_FILE_SIZE = 50 * 1024 * 1024   # skip any single inner file bigger than 50 MB

MAX_INNER_SCAN_BYTES = 10 * 1024 * 1024  # total bytes the slow checks look at (~10 s)
MAX_INNER_LOOKUPS = 10                   # most MalwareBazaar questions for inner files

#Make a fresh "budget": how much more zip-checking work this scan is allowed to do.
#It's a dictionary so every level of the recursion shares (and uses up) the same one.
def newBudget():
    return {"files": MAX_INNER_FILES,
            "scanBytes": MAX_INNER_SCAN_BYTES,
            "lookups": MAX_INNER_LOOKUPS,
            "ranOut": False,             # True once some file had to be skipped
            "tooDeep": False}            # True if a zip was nested deeper than MAX_ZIP_DEPTH

#AI Citation: Claude Code gave me structure for analyzeFile
#Analyze the file and return a dictionary of results.
#depth = how many zips deep this file is (0 = the file the person uploaded).
#budget = the shared zip-checking limits (made fresh for each upload).
#For files inside a zip (depth > 0) the name checks are skipped, since the zip check
#already looked at every name; otherwise 'invoice.pdf.exe' would count twice.
def analyzeFile(filename, data, depth=0, budget=None):
    if budget is None:        # the uploaded file: start a new budget
        budget = newBudget()
    reasons = [] 

    if depth == 0:
        #check 1: disguised file (a double extension like .pdf.exe)
        reasons.append(checkDoubleExtension(filename))

        #check 2: an invisible character flips the name to show a fake extension
        reasons.append(checkFlippedName(filename))

        #check 2b: invisible characters or look-alike fancy letters in the name
        reasons.append(checkHiddenChars(filename))

    #check 3: real type doesn't match extension
    reasons.append(checkMagicBytes(filename, data))

    #check 4: high entropy (which can indicate packing or encryption)
    reasons.append(checkEntropy(filename, data))

    #check 5 (done before the zip check on purpose): the file's fingerprint matches a known piece of malware.
    #(It's checked before the zip is opened so a failed MalwareBazaar question on
    #the zip itself stops the inner files from waiting on it too.)
    reasons.append(checkKnownHash(filename, data, depth, budget))

    #check 6: if the file is a zip, read its list of files and flag programs,
    #disguised programs, password-protected files, paths that escape the folder, and
    #zips inside the zip. Then unzip each file (in memory only) and run analyzeFile
    #on it too: this is the recursion (can find more than one problem)
    reasons.extend(checkZipContents(data, depth, budget, filename))

    #check 7: readable text hidden in the file that points to a shady server
    #(web addresses, IP addresses) or to running itself every time the computer starts
    reasons.extend(checkSuspiciousStrings(filename, data))

    #check 8: the EICAR test file, a harmless fake virus every scanner flags
    reasons.append(checkEicar(data))

    #check 9: Office macros (small programs inside Word/Excel/PowerPoint files),
    #whether they run by themselves, and what their code does
    reasons.extend(checkMacros(filename, data, depth))

    #check 10: RTF documents with embedded objects (where Word exploits hide)
    reasons.extend(checkRtf(data))

    #check 11: how a Windows program is built (encrypted data, hidden imports,
    #a payload stuck on the end)
    reasons.extend(checkPeLayout(filename, data))

    #check 12: JavaScript run through an obfuscator so people can't read it
    reasons.extend(checkObfuscatedScript(filename, data))

    #check 13: a machine-learning model (EMBER2024) reads Windows programs and PDFs,
    #including ones inside zips, and gives the chance they're malware (see ml_check.py)
    pe = parsePe(data)
    reasons.append(checkMachineLearning(data, pe is not None, pe is not None and pe["signed"]))

    #check 14: phishing web pages (fake logins, hidden pages, pages that build a file)
    reasons.extend(checkWebPage(filename, data))

    #checks 1-5, 8 and 13 return one reason, or None when they find nothing, so remove the Nones
    reasons = [reason for reason in reasons if reason is not None]

    #combine every reason's points into one score; higher = more likely to be malware
    score = combineScores([reason["points"] for reason in reasons])

    return {"score": score, "level": scoreToLevel(score), "reasons": reasons}

#AI Citation: Claude Code gave me structure for Check 1
################################################################################
# Check 1: double extension (like invoice.pdf.exe)
# (getExtensions is used by the other checks too)
################################################################################
def getExtensions(filename):
    #Return a list of extensions for the given filename.
    #(invisible characters are taken out first, so 'scan.pdf\u200d.lnk' still
    #gives ['pdf', 'lnk'] like Windows sees it; see Check 2b)
    name = removeHiddenChars(filename).strip().lower()
    parts = name.split(".")
    # parts[0] is the base name of theh file, while the rest are extensions
    # Ex: A name like 'hello.exe' gives ['hello', 'exe']
    if len(parts) <= 1 or (len(parts) == 2 and parts[0] == ""):
        #filenames that start with a dot don't actually have extensions
        return []
    #.strip() removes spaces around each extension, so a trick name like
    #'invoice.pdf      .exe' (spaces push '.exe' off the edge of the screen)
    #still gives ['pdf', 'exe'] instead of ['pdf      ', 'exe']
    exts = [ext.strip() for ext in parts[1:]]
    return [ext for ext in exts if ext != ""] #just returns the extensions

DOCUMENT_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "png", "mp4", "mp3", "jpeg"}
PROGRAM_EXTS = {"exe", "bat", "cmd", "sh", "py", "js", "jar", "com", "vbs", "scr", "ps1", "lnk",
                #more that run code when double-clicked on Windows: web-page apps (.hta),
                #installers (.msi), old DOS shortcuts (.pif), script files (.wsf) and
                #scrambled scripts (.vbe, .jse), and Control Panel add-ons (.cpl)
                "hta", "msi", "pif", "wsf", "vbe", "jse", "cpl"}
#Endings that aren't programs but are just as risky behind a fake document name:
#.reg changes Windows settings when opened, and .iso / .img are disk images that
#open like a folder (attackers use them to get around Windows' download warnings)
RISKY_EXTS = PROGRAM_EXTS | {"reg", "iso", "img"}

#checks if the file has at least two extensions. The second-to-last is a document
#and the last is a program type. if all three are true, then it adds +60 points.
def checkDoubleExtension(filename):
    exts = getExtensions(filename)
    if len(exts) >=2 and exts[-2] in DOCUMENT_EXTS and exts[-1] in RISKY_EXTS:
        return{"title": f'Disguised as a {exts[-2].upper()}',
               #the name alone is the trick, so don't claim to know what's inside
               #(checkMagicBytes reports what the file really is)
               "detail": f"The name ends in .{exts[-2]}.{exts[-1]}, a trick to make it look like a {exts[-2].upper()}. The computer goes by the last part (.{exts[-1]}), so it won't open as a {exts[-2].upper()}.",
               "points": 60}
    return None

#AI Citation: Claude Code wrote Check 2
################################################################################
# Check 2: flipped name (an invisible character shows a fake extension)
################################################################################
#Invisible characters that flip the direction text is shown in. Malware puts one in
#its name so 'photo\u202egpj.exe' shows up on screen as 'photoexe.jpg'.
FLIP_CHARS = "\u202a\u202b\u202d\u202e\u2066\u2067\u2068"

#Return True if the name contains one of the invisible text-flipping characters.
def hasFlipChar(filename):
    for char in filename:
        if char in FLIP_CHARS:
            #\u202a for example is one character long (Unicode)
            return True
    return False

#Return the text with each invisible flip character replaced by a visible '[flip]',
#so the page shows the name in its REAL order instead of the fake flipped one.
#Ex: 'photo\u202egpj.exe' gives 'photo[flip]gpj.exe' (not 'photoexe.jpg')
def revealFlipChars(text):
    for char in FLIP_CHARS:
        text = text.replace(char, "[flip]")
    return text

#Check if the name uses an invisible character to show a fake extension.
def checkFlippedName(filename):
    if not hasFlipChar(filename):
        return None
    exts = getExtensions(filename)
    realEnding = f" Its real ending is .{exts[-1]}." if exts != [] else ""
    return {"title": "Name is flipped backwards",
            "detail": "The name hides an invisible character that makes part of it show "
                      f"backwards, so it looks like a different kind of file.{realEnding}",
            "points": 60}

#AI Citation: Claude Code wrote Check 2b
################################################################################
# Check 2b: hidden or look-alike letters in a name
################################################################################
#Invisible characters that take up no space on screen. Real file names never need
#them; malware puts them in names like 'report.pdf\u200d\u200c.lnk' so the name
#looks odd to filters but normal to people.
HIDDEN_CHARS = "\u200b\u200c\u200d\u200e\u200f\u2060\u180e\ufeff\u00ad"

#"Mathematical" letters (U+1D400 to U+1D7FF) look like bold or italic normal letters,
#so '𝐒𝐄𝐓𝐔𝐏.exe' reads as 'SETUP.exe' to a person, but a filter looking for
#'setup' doesn't match it.
FANCY_LETTERS_START = 0x1D400
FANCY_LETTERS_END = 0x1D7FF

#Return the text with every invisible character taken out.
def removeHiddenChars(text):
    for char in HIDDEN_CHARS:
        text = text.replace(char, "")
    return text

#Return True if the name has invisible characters or look-alike fancy letters.
def hasHiddenChars(filename):
    for char in filename:
        if char in HIDDEN_CHARS or FANCY_LETTERS_START <= ord(char) <= FANCY_LETTERS_END:
            return True
    return False

#Return the text with each invisible character shown as '[hidden]', so the page
#doesn't print a name that looks normal. Ex: 'a.pdf\u200d.lnk' gives 'a.pdf[hidden].lnk'
def revealHiddenChars(text):
    for char in HIDDEN_CHARS:
        text = text.replace(char, "[hidden]")
    return text

#Check the uploaded file's own name for hidden or look-alike letters.
def checkHiddenChars(filename):
    if not hasHiddenChars(filename):
        return None
    return {"title": "Name uses hidden or look-alike letters",
            "detail": "The name has invisible characters or fancy look-alike letters in it. Real files never need these; malware uses them to slip past filters that look for names like 'setup.exe'.",
            "points": 30}

#AI Citation: Claude Code gave me structure for Check 3
################################################################################
# Check 3: real type vs. extension (magic bytes)
################################################################################
#the purpose of ALLOWED_EXTS is to allow certain file types to have multiple valid
#extensions; Ex: .jpg and .jpeg are both valid since they're the same file type
ALLOWED_EXTS = {
    #Adobe Illustrator (.ai) files are saved as PDFs inside, so other apps can preview them
    "pdf": {"pdf", "ai"},
    #Windows programs, plus add-ons that are programs too: .ocx/.cpl/.drv (Windows parts),
    #.efi (startup programs), .pyd (Python add-ons), .node (Node.js add-ons)
    "exe": {"exe", "dll", "scr", "sys", "com", "msi", "ocx", "cpl", "drv", "efi", "pyd", "node"},
    #lots of everyday formats are really zips inside: Office and OpenOffice/LibreOffice
    #documents, Apple Pages/Numbers/Keynote, e-books (.epub), Java and Android apps,
    #iPhone apps (.ipa), Python packages (.whl), browser and VS Code add-ons (.xpi,
    #.vsix), Google Earth (.kmz) and 3D-printing (.3mf) files
    #(.docm/.xlsm/.pptm are the macro-enabled versions; checkMacros looks inside them)
    "zip": {"zip", "docx", "xlsx", "pptx", "jar", "apk",
            "docm", "xlsm", "pptm", "dotx", "dotm", "xltx", "xltm", "potx", "potm",
            "ppsx", "ppsm", "xlam", "ppam",
            "odt", "ods", "odp", "odg", "pages", "numbers", "key", "epub",
            "aar", "war", "ipa", "whl", "xpi", "vsix", "nupkg", "kmz", "3mf"},
    "jpg": {"jpg", "jpeg", "jpe", "jfif", "jif"},
    #a.out is the default name for a compiled C program; .o = a compiled piece of one,
    #.ko = a Linux driver, .node = a Node.js add-on
    "elf": {"so", "elf", "bin", "out", "o", "ko", "node"},
    "macho": {"dylib", "bundle", "so", "o", "out", "node"},
    #any script language can start with '#!' (Ex: '#!/usr/bin/env node' for .js)
    "script": {"sh", "bash", "zsh", "fish", "ksh", "csh", "command", "py", "pl", "rb",
               "js", "mjs", "cjs", "ts", "php", "ps1", "lua", "tcl", "awk", "r"},
    "gz": {"gz", "tgz"},                     # .tgz = a .tar.gz with a shorter name
    "bz2": {"bz2", "tbz", "tbz2"},
    "xz": {"xz", "txz"},
    "zst": {"zst", "zstd"},
    "mp3": {"mp3"},
    "mp4": {"mp4", "m4a", "m4v", "mov", "3gp"},
    "heic": {"heic", "heif"},
    "ogg": {"ogg", "oga", "ogv", "opus"},
    "mkv": {"mkv", "webm"},
    #"OLE" is a little folder-inside-a-file format from old Microsoft software:
    #Office 97-2003 files, Outlook emails (.msg), Windows installers (.msi/.msp/.mst),
    #Visio (.vsd) and Publisher (.pub). The macros inside a .docm (vbaProject.bin) use it too
    "ole": {"doc", "dot", "xls", "xlt", "xla", "ppt", "pot", "pps", "msg",
            "msi", "msp", "mst", "vsd", "pub", "bin"},
}

#A look up list of file signatures (magic bytes: the first few bytes that each file
#type starts with)
SIGNATURES = [
    (b"MZ",                "exe"),   # Windows program (also needs 'PE', see isWindowsProgram)
    (b"\x7fELF",           "elf"),   # Linux program
    (b"\xcf\xfa\xed\xfe",  "macho"), # Mac program (64-bit)
    (b"\xce\xfa\xed\xfe",  "macho"), # Mac program (32-bit)
    (b"\xfe\xed\xfa\xcf",  "macho"), # Mac program (64-bit, older byte order)
    (b"\xfe\xed\xfa\xce",  "macho"), # Mac program (32-bit, older byte order)
    (b"\xca\xfe\xba\xbe",  "macho"), # Mac program for several chips (see isMacUniversal)
    (b"#!",                "script"),# script that names the program that runs it, like '#!/bin/sh'
    (b"%PDF",              "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff",      "jpg"),
    (b"GIF87a",            "gif"),
    (b"GIF89a",            "gif"),
    (b"PK\x03\x04",        "zip"),   # also .docx/.xlsx/.pptx/.jar - they're zips inside!
    (b"\x1f\x8b",            "gz"),    # gzip
    (b"7z\xbc\xaf\x27\x1c",  "7z"),    # 7-Zip
    (b"Rar!",               "rar"),   # RAR
    (b"BZh",                "bz2"),   # bzip2 (also needs a digit next, see detectRealType)
    (b"\xfd7zXZ\x00",       "xz"),    # xz
    (b"\x28\xb5\x2f\xfd",   "zst"),   # zstandard
    (b"ID3",                "mp3"),   # mp3 with a tag (song name, artist...)
    (b"\xff\xfb",           "mp3"),   # mp3 without a tag
    (b"\xff\xf3",           "mp3"),
    (b"\xff\xf2",           "mp3"),
    (b"OggS",               "ogg"),   # ogg audio/video
    (b"fLaC",               "flac"),  # flac audio
    (b"\x1a\x45\xdf\xa3",   "mkv"),   # mkv / webm video
    (b"MSCF",               "cab"),   # Windows cabinet file (used by installers)
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),  # old Office file (.doc/.xls/.ppt) and
                                             # a few others; see ALLOWED_EXTS["ole"]
    (b"ITSF",               "chm"),   # Windows help file (compressed inside)
    (b"wOFF",               "woff"),  # web font
    (b"wOF2",               "woff2"), # web font (newer)
]

IMAGE_TYPES = {"jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "avif"}
PROGRAM_TYPES = {"exe", "elf", "macho", "script"}  # real types that run as programs

#AI Citation: Claude Code wrote the isWindowsProgram and isMacUniversal functions
#A real Windows program starts with 'MZ', and the number stored at byte 60 points
#to a second marker, 'PE\0\0'. Checking both means a text file that just happens to
#start with 'MZ' (like 'MZ Smith - notes') isn't mistaken for a program.
def isWindowsProgram(data):
    #
    if len(data) < 64:
        return False
    #PE marker is a signature inside a file that helps identify it as as Windows
    #executable
    peStart = readInt(data, 60, 4)           # where the 'PE' marker should be
    #so this function checks whether a file is a real Windows PE by looking for 
    #the PE marker at its expected location; if False, then the file just happened
    #to start with MZ
    return data[peStart:peStart + 4] == b"PE\x00\x00"

#AI Citation: Claude Code wrote parsePe
#Read a Windows program's header and its list of sections (the parts it's split
#into, like '.text' for code and '.rsrc' for icons). Returns a dictionary, or None
#if it isn't a Windows program or the header is cut off:
#  "entry"    = where the code starts running (an address inside some section)
#  "sections" = list of {"name", "rawStart", "rawSize", "virtStart", "virtSize", "runs"}
#               ("runs" = True if the section holds code that's allowed to run)
#  "isDotNet" = True for C#/.NET programs, "signed" = True if it has a signature
#  "overlay"  = bytes stuck on after the last section (installers keep their files there)
PE_SECTION_RUNS = 0x20000000                 # section flag: "this part can run as code"

def parsePe(data):
    if not isWindowsProgram(data):
        return None
    pe = readInt(data, 60, 4)
    numSections = readInt(data, pe + 6, 2)
    optSize = readInt(data, pe + 20, 2)      # size of the "optional" header after it
    opt = pe + 24
    if opt + optSize > len(data):
        return None
    magic = readInt(data, opt, 2)            # 0x10b = 32-bit, 0x20b = 64-bit
    entry = readInt(data, opt + 16, 4)
    #the "data directories": a table of (address, size) pairs for special parts.
    ##4 is the signature and #14 is the .NET header
    dirStart = opt + (96 if magic == 0x10b else 112)
    numDirs = min(readInt(data, dirStart - 4, 4), 16)
    dirs = []
    for i in range(numDirs):
        dirs.append((readInt(data, dirStart + 8 * i, 4), readInt(data, dirStart + 8 * i + 4, 4)))

    sections = []
    pos = opt + optSize
    for i in range(min(numSections, 96)):
        if pos + 40 > len(data):
            break
        sections.append({"name": data[pos:pos + 8].rstrip(b"\x00").decode("latin-1"),
                         "virtSize": readInt(data, pos + 8, 4),
                         "virtStart": readInt(data, pos + 12, 4),
                         "rawSize": readInt(data, pos + 16, 4),
                         "rawStart": readInt(data, pos + 20, 4),
                         "runs": readInt(data, pos + 36, 4) & PE_SECTION_RUNS != 0})
        pos += 40
    end = max([s["rawStart"] + s["rawSize"] for s in sections] + [0])
    signed = len(dirs) > 4 and dirs[4][1] > 0
    sigSize = dirs[4][1] if signed else 0    # the signature sits after the sections too,
                                             # so it isn't counted as overlay
    return {"entry": entry, "sections": sections,
            "imports": dirs[1][1] if len(dirs) > 1 else 0,   # size of the import list
            "isDotNet": len(dirs) > 14 and dirs[14][1] > 0,
            "signed": signed,
            "overlayStart": end,                     # the extra data starts right after
            "overlay": max(len(data) - end - sigSize, 0),
            #where the signature is (its directory entry holds a file position, not
            #an address), and how big it is. Malware can pad the signature, too
            "sigStart": dirs[4][0] if signed else 0,
            "sigSize": sigSize}

#Mac programs for several chips and Java .class files both start with CAFEBABE.
#In a Mac program the next number is how many chips it supports (small, like 2);
#in a Java file it's the Java version (45 or more).
def isMacUniversal(data): 
    #this number is stored biggest byte first, unlike zip's numbers
    return len(data) >= 8 and int.from_bytes(data[4:8], "big") < 45

#Detect the real type of the file based on its signature.
def detectRealType(data):
    #these have their marker a few bytes in, not at the very start
    if data[4:8] == b"ftyp":                 # mp4/mov video, or an iPhone heic photo
        if data[8:12] in (b"heic", b"heix", b"mif1"):
            return "heic"
        if data[8:12] in (b"avif", b"avis"):     # AVIF photo (a newer web image format)
            return "avif"
        return "mp4"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"

    for sig, ext in SIGNATURES:
        if data.startswith(sig):
            if ext == "exe" and not isWindowsProgram(data): 
                continue                     # starts with 'MZ' but isn't a program
            if sig == b"\xca\xfe\xba\xbe" and not isMacUniversal(data):
                continue                     # a Java file, not a Mac program
            if ext == "bz2" and not data[3:4].isdigit(): 
                continue                     # 'BZh' must be followed by a digit 1-9, so a
                                             # text file starting 'BZh...' isn't mistaken
            return ext

    #a Mac disk image (.dmg) keeps its marker 'koly' 512 bytes from the END
    if len(data) >= 512 and data[-512:-508] == b"koly":
        return "dmg" 
    return None 

#Check if the file's real type (from its magic bytes) matches its extension.
#Returns a reason dictionary if they don't match, or None if everything is fine.
#Readable names for each kind of program, for warning messages.
PROGRAM_NAMES = {"exe": "Windows program", "elf": "Linux program",
                 "macho": "Mac program", "script": "script"}

#Extensions whose files always start with a known marker (magic bytes), so a file
#with one of these names and no marker isn't what its name says. Left out:
#scripts (no marker needed), names used by more than one kind of file
#(.bin, .o, .out, .so, .node, .ko, .key), formats with several markers (.mp3,
#.mov), old DOS programs (.com, which are raw code with no marker at all, like
#the EICAR test file), and old Illustrator files (.ai, which can be PostScript
#instead of PDF).
EXPECT_MAGIC = ({ext for kind, exts in ALLOWED_EXTS.items() if kind != "script" for ext in exts}
                | {ext for sig, ext in SIGNATURES if ext != "script"}
                | {"webp", "avif", "heic", "dmg"}) - {"bin", "o", "out", "so", "node", "ko", "key", "mp3", "mov", "com", "ai"}

def checkMagicBytes(filename, data):
    exts = getExtensions(filename)
    realType = detectRealType(data)

    if exts == []:
        return None
    if realType is None:
        return checkUnknownType(exts[-1], data)

    claimedExt = exts[-1] #how the extension is claimed in the filename

    #looks up real type in ALLOWED_EXTS to see if claimed extension can have
    #that type; Ex: a file is claimed to be .zip, so it's allowed extensions are
    #.zip, .docx, .xlsx, etc
    allowed = ALLOWED_EXTS.get(realType, {realType})
    if claimedExt in allowed:
        return None #honest file, no mismatch 

    #an image named as a different kind of image is harmless
    if realType in IMAGE_TYPES and claimedExt in IMAGE_TYPES:
        return None

    #checks whether a script is disguised as another type of file
    if realType == "script":
        return {"title": "Script in disguise",
                "detail": f"It's really a script (it starts with '#!'), but it's named .{claimedExt}.",
                "points": 30}

    #a program named as a different kind of program (like a Mac program named
    #.exe) isn't pretending to be a harmless file, but its name is still lying
    #about what it is, so it's a smaller warning than "Program in disguise"
    programExts = PROGRAM_EXTS | ALLOWED_EXTS["exe"]
    
    #first checks if realType is an actual program, then checks if claimedExt is a
    #program extension; if True, then it's claiming to be the wrong type of program
    if realType in PROGRAM_TYPES and claimedExt in programExts:
        return {"title": "Program for a different system",
                "detail": f"It's really a {PROGRAM_NAMES[realType]}, but it's named .{claimedExt}.",
                "points": 30}

    #checks if the program has a non-program name (checks if type is a program)
    if realType in PROGRAM_TYPES:
        return {"title": "Program in disguise",
                "detail": f"It's really a program, but it's named .{claimedExt}.",
                "points": 60}

    #any other mismatch (e.g. a JPG saved as .png) (usually harmless)
    return {"title": "File type mismatch",
            "detail": f"It's really a {realType.upper()} file, but it's named .{claimedExt}.",
            "points": 5}

#Return True if the data starts like a web page (after any spaces or a text marker).
WEB_PAGE_STARTS = (b"<!doctype html", b"<html", b"<script", b"<head", b"<body")

def isWebPage(data):
    start = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return start.startswith(WEB_PAGE_STARTS)

#The file's bytes don't match any type Cheztrap knows. That's normal for text and
#scripts, but a .jpg or .pdf should always start with its marker, so say so.
#It's a small warning: it may just be a broken or unusual file.
def checkUnknownType(ext, data):
    if len(data) == 0 or ext not in EXPECT_MAGIC:
        return None
    #PDF readers accept a little junk before '%PDF', so allow it in the first 1 KB
    if ext in ALLOWED_EXTS["pdf"] and b"%PDF" in data[:1024]:
        return None
    #a web page named like a document or picture. Opened in a browser, its code runs,
    #which phishing uses to show a fake login page or build a download on the spot
    if isWebPage(data):
        return {"title": "Web page in disguise",
                "detail": f"It's named .{ext}, but it's really a web page, which can run code when it's opened in a browser. Phishing files use this disguise.",
                "points": 40}
    #a .docx or .xlsx should be a zip, but Word and Excel also open one saved as a
    #single XML file. Scanners that expect a zip don't look inside, so attackers use
    #it to hide a part that loads from the internet
    if ext in OFFICE_ZIP_EXTS and data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<?xml"):
        text = data[:MAX_RELS_SIZE].decode("utf-8", errors="replace")
        remote = remotePartReasons(findRemoteParts(text))
        if remote != []:
            remote[0]["detail"] = f"It's named .{ext} but saved as plain XML, which Office still opens. " + remote[0]["detail"]
            return remote[0]
        return {"title": "Office file saved as plain XML",
                "detail": f"It's named .{ext}, but instead of the normal zip it's a single XML file. Office still opens it, but many scanners don't look inside, so attackers use this to slip past them.",
                "points": 30}
    return {"title": "Unknown file type",
            "detail": f"It's named .{ext}, but its contents don't start like a .{ext} file "
                      f"(or any type Cheztrap knows). It may be broken, or not what its name says.",
            "points": 5}

#AI Citation: Claude Code gave me structure for Check 4
################################################################################
# Check 4: entropy (scrambled contents)
################################################################################
#Calculate the Shannon entropy of the given data
def entropy(data):
    if len(data) == 0: 
        return 0.0     
    counts = [0] * 256 
    for byte in data:  
        counts[byte] += 1 
    ent = 0.0 
    for count in counts: 
        if count > 0: 
            p = count / len(data) 
            ent -= p * math.log2(p)
    return ent 

#set of files that are already typically alraedy compressed
COMPRESSED_TYPES = {"zip", "png", "jpg", "gif", "pdf", "gz", "7z", "rar",
                    "bz2", "xz", "zst", "dmg",
                    "mp3", "mp4", "heic", "webp", "ogg", "flac", "mkv",
                    "avif", "cab", "woff", "woff2", "chm"}

#Counting every byte of a big file in a Python loop is slow, so entropy looks at
#the first 3 MB and the last 1 MB only. That's fine for entropy, since it measures
#how scrambled the file is overall (it isn't searching for one hidden thing).
#The strings check always searches the whole file.
SCAN_START = 3 * 1024 * 1024
SCAN_END = 1 * 1024 * 1024

#Return the part of the file entropy should look at. The two pieces are joined
#with a zero byte.
def scanPart(data):
    #checks whether the file is 4MB or smaller. If it is, return the entire binary
    #contents
    if len(data) <= SCAN_START + SCAN_END:
        return data
    return data[:SCAN_START] + data[-SCAN_END:]

#Entropy is measured in 4 KB blocks, since a whole-file average hides a scrambled
#part behind normal parts. Ex: a program that's 1/3 encrypted and 2/3 normal
#averages about 3.6, far below the cutoff, but a third of its blocks are near 8.
BLOCK_SIZE = 4096
HIGH_ENTROPY = 7.2          # a block above this looks scrambled (real text is about 4-5)

#Return (the share of blocks that look scrambled from 0 to 1, the highest block's
#entropy). A file smaller than one block counts as one block.
def blockEntropy(data):
    high = 0
    blocks = 0
    highest = 0.0
    for start in range(0, len(data), BLOCK_SIZE):
        block = data[start:start + BLOCK_SIZE]
        if len(block) < 256 and blocks > 0:  # a tiny last piece can't be judged fairly
            break
        ent = entropy(block)
        blocks += 1
        highest = max(highest, ent)
        if ent > HIGH_ENTROPY:
            high += 1
    return high / blocks, highest

#How much of a file must look scrambled before it counts, by kind of file:
PACKED_SHARE = 0.25         # programs: normal ones have some compressed pictures and data
TEXT_SHARE = 0.10           # text: real text is never scrambled, so even a little counts
OTHER_SHARE = 0.50          # anything else: many harmless formats are partly compressed

#A Windows program whose code looks fine is only called packed if most of the
#whole file is scrambled
MOSTLY_SCRAMBLED = 0.60

#Normal compiled code has entropy around 5.5 to 6.8; code that's been squished or
#encrypted (so it has to unpack itself when it runs) is above this
PACKED_CODE_ENTROPY = 7.0
MAX_SECTION_SCAN = 2 * 1024 * 1024           # only measure the first 2 MB of a section

#Section names that packers (tools that squish or encrypt a program) leave behind.
#Lowercase, since they're compared in lowercase.
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".mpress1", ".mpress2",
                   ".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".petite",
                   ".nsp0", ".nsp1", ".nsp2", ".enigma1", ".enigma2", "pec2", ".packed",
                   ".perplex", "pebundle", ".boom", ".spack", ".ccg", ".yp", ".mew"}

#Return a "Packed program" reason if a Windows program's sections show it's packed:
#a packer's section name, or a code section that's scrambled. Otherwise None.
def checkPackedPe(pe, data):
    for section in pe["sections"]:
        if section["name"].strip().lower() in PACKER_SECTIONS:
            return {"title": "Packed program",
                    "detail": f"It has a section named '{section['name']}', left by a tool that squishes or encrypts programs so scanners can't read their code. Malware often does this.",
                    "points": 40}
    for section in pe["sections"]:
        if not section["runs"] or section["rawSize"] < 1024:
            continue
        start = section["rawStart"]
        ent = entropy(data[start:start + min(section["rawSize"], MAX_SECTION_SCAN)])
        if ent > PACKED_CODE_ENTROPY:
            return {"title": "Packed program",
                    "detail": f"Its code section '{section['name']}' is scrambled (entropy {ent:.2f} out of 8.0; normal code is under {PACKED_CODE_ENTROPY}), so its real code is hidden until it runs. Malware often does this.",
                    "points": 40}
    return None

#Return the bytes of a Windows program's own sections, leaving out its icons and
#pictures (.rsrc) and anything stuck on after the last section. At most what
#scanPart would give, so big programs stay fast.
def peSectionData(pe, data):
    pieces = []
    total = 0
    for section in pe["sections"]:
        if section["name"].strip().lower() == ".rsrc":
            continue
        size = min(section["rawSize"], SCAN_START + SCAN_END - total)
        if size <= 0:
            break
        pieces.append(data[section["rawStart"]:section["rawStart"] + size])
        total += size
    return b"".join(pieces)

#AI Citation: Claude Code wrote checkPeLayout
#A data section (not code, not icons) is where a program keeps its text and
#tables, which are readable (entropy about 4-6.5). One that's almost fully
#scrambled is usually an encrypted payload the program unpacks when it runs.
ENCRYPTED_DATA_ENTROPY = 7.2
MIN_ENCRYPTED_DATA = 16 * 1024               # ignore small sections (keys, tables)
MOSTLY_OVERLAY = 0.5                         # half the file stuck on after the program
MIN_PADDING = 10 * 1024 * 1024               # 10 MB+ of filler counts as padding
PADDING_ENTROPY = 1.0                        # filler is almost all one byte (real data is 4+)
PADDING_SAMPLE = 64 * 1024                   # bytes measured at each spot

#Return True if the size bytes starting at start are mostly filler: checks 2 spots
#(the middle and the end) instead of all of it, so a 100 MB file stays fast. The
#start is skipped, since a real payload or certificate can come before the filler.
def isPadding(data, start, size):
    if size < MIN_PADDING or start + size > len(data):
        return False
    for spot in (start + size // 2, start + size - PADDING_SAMPLE):
        if entropy(data[spot:spot + PADDING_SAMPLE]) > PADDING_ENTROPY:
            return False
    return True

#Return True if a section's bytes are mostly real compressed data (gzip streams that
#actually unpack, or Go/MinGW debug info marked 'ZLIB') rather than encrypted data.
#Compressed data looks just as scrambled, but anyone can unpack it, so it isn't
#hiding anything. (ttyd keeps its web page gzipped like this, and Go programs
#keep their debug info compressed.)
MAX_GZIP_STREAMS = 10                         # most gzip starts tried per section
MAX_UNPACKED = 64 * 1024 * 1024               # stop unpacking after this much (zip bombs)

def isCompressedData(part):
    if part[:4] == b"ZLIB":
        return True
    unpackedFrom = 0                          # how many bytes turned out to be gzip
    pos = part.find(b"\x1f\x8b\x08")
    tries = 0
    while pos != -1 and tries < MAX_GZIP_STREAMS:
        tries += 1
        unpacker = zlib.decompressobj(31)     # 31 = expect a gzip header
        rest = part[pos:]
        produced = 0
        try:
            while rest and not unpacker.eof and produced < MAX_UNPACKED:
                produced += len(unpacker.decompress(rest, 1024 * 1024))
                rest = unpacker.unconsumed_tail
        except zlib.error:
            pos = part.find(b"\x1f\x8b\x08", pos + 3)
            continue
        used = len(part) - pos - len(unpacker.unused_data) - len(rest)
        unpackedFrom += used
        pos = part.find(b"\x1f\x8b\x08", pos + max(used, 3))
    return unpackedFrom >= len(part) // 2

#Return a list of reasons about how a Windows program is laid out (could be empty).
def checkPeLayout(filename, data):
    pe = parsePe(data)
    if pe is None:
        return []
    reasons = []

    #signed installers (like VLC's) keep compressed setup data in a data section too,
    #so only unsigned programs are checked for this. Sections named like '/19' are
    #debug info (Go and MinGW programs), not data the program uses.
    for section in pe["sections"]:
        name = section["name"].strip().lower()
        if (pe["signed"] or section["runs"] or name == ".rsrc" or name.startswith("/")
                or section["rawSize"] < MIN_ENCRYPTED_DATA):
            continue
        start = section["rawStart"]
        part = data[start:start + min(section["rawSize"], MAX_SECTION_SCAN)]
        ent = entropy(part)
        if ent > ENCRYPTED_DATA_ENTROPY and not isCompressedData(part):
            reasons.append({"title": "Encrypted data inside program",
                            "detail": f"Its data section '{section['name']}' is scrambled (entropy {ent:.2f} out of 8.0; normal data is under 6.5). Malware hides its real payload like this and decrypts it when it runs.",
                            "points": 30})
            break

    #every normal program lists the Windows parts it uses (its "imports", like
    #kernel32.dll). One with code but no list finds them in secret while running,
    #so scanners can't see what it does. (.NET programs and resource-only DLLs,
    #which have no code to run, are left out.)
    hasCode = any(s["runs"] for s in pe["sections"])
    #Signed programs are left out too: some signed launchers (like AnyDesk's) are a
    #tiny stub that unpacks the real app, and most malware carries no signature at all.
    if (pe["imports"] == 0 and pe["entry"] != 0 and hasCode and not pe["isDotNet"]
            and not pe["signed"]):
        reasons.append({"title": "Hides what it uses",
                        "detail": "It doesn't list which parts of Windows it uses, which normal programs always do. It looks them up in secret while it runs so scanners can't tell what it does.",
                        "points": 30})

    #a program padded with megabytes of nothing (zeros, or one byte over and over).
    #Many scanners skip files over a size limit (often 32-100 MB), so malware is
    #blown up with junk to get past them. Installers' extra data is compressed,
    #so it's never this empty.
    paddingSize = 0
    if isPadding(data, pe["overlayStart"], pe["overlay"]):
        paddingSize = pe["overlay"]
    elif isPadding(data, pe["sigStart"], pe["sigSize"]):
        paddingSize = pe["sigSize"]          # a real signature is only a few KB
    if paddingSize > 0:
        megabytes = round(paddingSize / (1024 * 1024))
        reasons.append({"title": "Padded with junk",
                        "detail": f"About {megabytes} MB of empty filler is stuck on the end of the program. Malware is blown up like this to be too big for virus scanners to check.",
                        "points": 40})

    #installers keep the app they install stuck on the end, but they're nearly
    #always signed by their maker, so this only counts for unsigned programs
    elif not pe["signed"] and pe["overlay"] > MOSTLY_OVERLAY * len(data):
        percent = round(100 * pe["overlay"] / len(data))
        reasons.append({"title": "Mostly extra data on the end",
                        "detail": f"{percent}% of the file is extra data stuck on after the program, and it isn't signed by its maker. Droppers hide their payload this way.",
                        "points": 20})
    return reasons

#File types that should be plain, readable text.
TEXT_EXTS = {"txt", "csv", "tsv", "md", "log", "html", "htm", "xml", "json",
             "yaml", "yml", "ini", "cfg", "css", "svg", "rtf"}

#Check if the file's entropy is unusually high (which can indicate packing or
#encryption).
def checkEntropy(filename, data):
    #rules out small files
    if len(data) < 1024:
        return None

    #rules out normally compressed files because they have high entropy but are not
    #malicious; if they are malicious, it wouldn't matter becauase you cannot 
    #determine if a file is malicious just by looking at its entropy
    realType = detectRealType(data)
    if realType in COMPRESSED_TYPES:
        return None

    #Windows installers (.msi/.msp) are OLE files that carry the program inside
    #them compressed, like a zip does, so scrambled contents are normal there
    exts = getExtensions(filename)
    if realType == "ole" and exts != [] and exts[-1] in ("msi", "msp"):
        return None

    #measure each 4 KB block, and see how much of the file looks scrambled
    #(packed or encrypted)
    share, highest = blockEntropy(scanPart(data))
    percent = round(share * 100)

    #how much scrambling matters depends on what kind of file it is:
    #a program with scrambled parts is "packed": its real code is hidden so
    #scanners can't read it, which is a common malware trick
    if isProgram(filename, data):
        #Windows programs: look at the code itself, not the whole file, since normal
        #programs carry compressed icons and pictures (Ex: PuTTY's puttygen.exe is
        #35% scrambled but its code is plain)
        pe = parsePe(data)
        if pe is not None:
            packed = checkPackedPe(pe, data)
            if packed is not None:
                return packed
            #only the program's own sections count, not its icons (.rsrc) or the
            #data stuck on the end: installers (7-Zip, Python, VLC...) keep the whole
            #compressed app there, so 80-98% of an installer looks scrambled
            share, highest = blockEntropy(peSectionData(pe, data))
            percent = round(share * 100)
            if share < MOSTLY_SCRAMBLED:
                return None
        elif share < PACKED_SHARE:
            return None
        return {"title": "Packed program",
                "detail": f"{percent}% of this program is scrambled (entropy up to {highest:.2f} out of 8.0), so its real code is hidden from scanners. Malware often does this.",
                "points": 40}

    #a file named as text should be readable (real text scores about 4-5), so
    #scrambled parts mean the name is lying about what's inside
    if exts != [] and exts[-1] in TEXT_EXTS:
        if share < TEXT_SHARE:
            return None
        return {"title": "Not really text",
                "detail": f"It's named .{exts[-1]}, but {percent}% of it is scrambled (entropy up to {highest:.2f} out of 8.0) instead of readable text. It could be hiding encrypted data.",
                "points": 30}

    #any other file: lots of harmless files are encrypted or compressed in ways
    #Cheztrap doesn't recognize, so this alone is only a small warning
    if share < OTHER_SHARE:
        return None
    #named like a document or picture (which always starts with a marker), but it
    #has no marker and is scrambled all through: an encrypted payload in disguise,
    #waiting for another piece of malware to decrypt it
    if realType is None and exts != [] and exts[-1] in EXPECT_MAGIC and share >= MOSTLY_SCRAMBLED:
        return {"title": "Encrypted data with a fake name",
                "detail": f"It's named .{exts[-1]}, but it's really scrambled data ({percent}% scrambled, entropy up to {highest:.2f} out of 8.0) with no .{exts[-1]} marker. Malware hides encrypted payloads this way.",
                "points": 35}
    return {"title": "Hiding its contents",
            "detail": f"{percent}% of the file looks scrambled (entropy up to {highest:.2f} out of 8.0), which is how malware hides its contents.",
            "points": 20}

#AI Citation: Claude Code gave me structure for Check 5
################################################################################
# Check 5: known malware fingerprint (local list, then MalwareBazaar)
################################################################################
#Where the list of known-bad fingerprints lives: next to this file, no matter
#which folder the app is started from.
HASH_LIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_hashes.txt")

#Read known_hashes.txt and return a set of SHA-256 fingerprints (lowercase).
#Blank lines and lines starting with '#' are skipped, and anything after the
#fingerprint on a line (like a name) is ignored. 
#Ex: the line 'abc123... eicar' adds 'abc123...'
def loadKnownHashes(path):
    hashes = set()                           # a set makes "is it in here?" instant
    if not os.path.exists(path):             # no list yet: nothing is known-bad
        return hashes
    with open(path) as f:                    # 'with' closes the file when done
        for line in f:                       # one fingerprint per line
            line = line.strip()              # remove spaces and the newline
            if line == "" or line.startswith("#"):   # blank line or comment
                continue
            hashes.add(line.split()[0].lower())      # keep just the fingerprint
    return hashes

#Loaded once when the app starts, instead of re-reading the file for every scan.
#(Restart the app after adding new fingerprints.)
KNOWN_HASHES = loadKnownHashes(HASH_LIST_PATH)

#Return the uploaded file's SHA-256 fingerprint as 64 hex characters.
#Changing even one byte of the file gives a completely different fingerprint.
def sha256Of(data):
    return hashlib.sha256(data).hexdigest()

#MalwareBazaar (bazaar.abuse.ch) is a free, shared database of malware that security
#researchers upload every day. We send it ONLY the file's fingerprint (never the
#file), and it tells us if that fingerprint belongs to known malware.
MB_API_URL = "https://mb-api.abuse.ch/api/v1/"
MB_TIMEOUT = 5                               # seconds to wait before giving up

#AI Citation: Claude Code was responsible for MalwareBazaar API key handling
#checks path of file that contains the MalwareBazaar API key
MB_KEY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malwarebazaar_key.txt")

#Return the MalwareBazaar API key, or None if there isn't one.
def loadMbKey():
    key = os.environ.get("MALWAREBAZAAR_KEY")    # 1st choice: environment variable
    if key:
        return key.strip()
    if os.path.exists(MB_KEY_PATH):               # 2nd choice: the key file
        with open(MB_KEY_PATH) as f:
            key = f.read().strip()
        if key != "":
            return key
    #no api key found
    return None

MB_KEY = loadMbKey()                         # read once when the app starts

#Answers we've already gotten, so scanning the same file twice doesn't ask again.
#reuses previously stored result without contacting Malwareıazaar again
mbCache = {}

#Ask MalwareBazaar about a fingerprint. Returns a dict of info about the malware
#if it's known, None if it isn't known, or "error" if we couldn't ask (no key,
#no internet, the site is down...).
def lookupMalwareBazaar(fingerprint):
    if MB_KEY is None:                       # no key: can't ask
        return "error"
    #checks whether your scanner has already asked MalwareBazaar about that 
    #fingerprint. If so, it returns the stored answer immediately
    if fingerprint in mbCache:
        return mbCache[fingerprint]

    #the API wants a POST web form: query=get_info&hash=<fingerprint>

    #prepare information to send; MalwareBazaar expects two pieces of info:
    #1) "query": "get_info" - tells MalwareBazaar what we want to do (get info about a file)
    #2) "hash": <fingerprint> - tells MalwareBazaar which file fingerprint to search for
    form = urllib.parse.urlencode({ #converts dict into a URL-encoded string, like "query=get_info&hash=<fingerprint>"
        "query": "get_info", 
        "hash": fingerprint
    }).encode() #.encode converts that string to bytes
    #constructs API request with address of MalwareBazaar's API, info want to send, your API key
    request = urllib.request.Request(MB_API_URL, data=form,
                                     headers={"Auth-Key": MB_KEY})   # proves who's asking
    #everything that reads the answer is inside the 'try' too, so an answer in a
    #shape we don't expect (not a dictionary) can't crash the scan
    try: #sends requst to MalwareBazaar and waits for a response
        with urllib.request.urlopen(request, timeout=MB_TIMEOUT) as response:
            answer = json.loads(response.read()) #answer now contains info received from MalwareBazaar
        status = answer.get("query_status") 
        if status == "ok" and answer.get("data"):     # known malware: 'data' is a list of matches
            #if malware match is found, info will store a dictionary containing
            #malware information
            info = answer["data"][0]
            if not isinstance(info, dict):   # not the shape we expect
                return "error"
        elif status == "hash_not_found":     # MalwareBazaar has never seen this file
            info = None
        else:                                # any other status means something went wrong
            return "error"
    except Exception:                        # no internet, timeout, bad key, broken reply...
        return "error"                       # (not cached, so it tries again next time)
    mbCache[fingerprint] = info              # remember the answer
    return info

#Return a reason if the file's fingerprint is known malware, or None.
#Step 1: our own list (known_hashes.txt): instant and works offline.
#Step 2: if it's not on our list, ask MalwareBazaar.
def checkKnownHash(filename, data, depth=0, budget=None):
    fingerprint = sha256Of(data)             # this file's fingerprint

    #step 1: our own list
    if fingerprint in KNOWN_HASHES:
        return {"title": "Known malware",
                "detail": f"This file's fingerprint matches a known bad file on the list ({fingerprint[:12]}...).",
                "points": 100,
                #shown under the reason on the page, with a Copy button
                "evidence": {"fingerprint": fingerprint, "matchedOn": "Cheztrap's known-file list"}}

    #step 2: MalwareBazaar. Each question takes ~0.5 s, so for files inside a zip
    #only ask about programs (where malware hides), and only a few per scan
    if depth > 0:
        if budget is None or budget["lookups"] <= 0 or not isProgram(filename, data):
            #skip MalwareBazaar lookup
            return None
        budget["lookups"] -= 1
    info = lookupMalwareBazaar(fingerprint)
    #Handle an unsuccessful API request
    if info == "error":
        #couldn't ask (site down, slow internet...). Don't ask again for the other
        #files in this zip, or each one could wait MB_TIMEOUT seconds in a row
        if budget is not None:
            budget["lookups"] = 0
        return None
    #handles unknown fingerprints
    if info is None:  # MalwareBazaar doesn't know it: no reason
        return None
    #so now we know that info is a dicitonary containing malware info
    #'signature' is the malware family's name (like 'AgentTesla'); it can be missing
    family = info.get("signature") or "an unnamed malware family"
    firstSeen = (info.get("first_seen") or "an unknown date")[:10]   # just the date part
    return {"title": "Known malware (MalwareBazaar)",
            "detail": f"MalwareBazaar's database lists this exact file as {family}, first seen {firstSeen}.",
            "points": 100,
            "evidence": {"fingerprint": fingerprint, "matchedOn": "MalwareBazaar"}}

#AI Citation: Claude Code wrote Check 6, part 1 and part 2
################################################################################
# Check 6, part 1: reading a zip's list of files
# (part 2, right after this, checks what's in the zip)
################################################################################
#Read a little-endian number (zip stores the smallest byte first).
#convert a specific portion of the file's bytes into an integer
#data = raw byte contents of the file
#start = starting position of the number in the file
#size = number of bytes to read
def readInt(data, start, size):
    #ZIP files store their numerical fields in little-endian order, meaning the least 
    #significant byte comes first (byte with the smallest place value)
    return int.from_bytes(data[start:start + size], "little")

#lists what's inside the zip file, and whether each entry is encrypted 
#returns None if the zip is broken
def listZipEntries(data):
    end = data.rfind(b"PK\x05\x06")
    if end == -1 or end + 22 > len(data):    # no end record, or it's cut off
        return None
    count = readInt(data, end + 10, 2)       # how many files are inside
    pos = readInt(data, end + 16, 4)         # where the table of contents starts

    entries = []
    for i in range(count):
        # each entry is at least 46 bytes and must start with PK\x01\x02
        if pos + 46 > len(data) or data[pos:pos + 4] != b"PK\x01\x02":
            return None                      # broken or fake zip
        flags = readInt(data, pos + 8, 2)
        nameLen = readInt(data, pos + 28, 2)
        extraLen = readInt(data, pos + 30, 2)
        commentLen = readInt(data, pos + 32, 2)
        if pos + 46 + nameLen > len(data):   # name runs past the end of the file
            return None
        name = data[pos + 46 : pos + 46 + nameLen].decode("utf-8", errors="replace")
        isEncrypted = flags & 1 != 0         # bit 0 of flags = password-protected
        entries.append((name, isEncrypted))
        pos = pos + 46 + nameLen + extraLen + commentLen   # jump to the next entry
    return entries


################################################################################
# Check 6, part 2: what's in the zip (names, then unzipping each file)
################################################################################
#Files that run as soon as you double-click them, which is how malware in a zip
#tricks people. (.py and .sh files just open in an editor, so a zip of homework
#isn't flagged.) They're split in two:
#  real programs: compiled, so Cheztrap can't read what they'll do -> bigger warning
#  scripts: plain text that runs on Windows when double-clicked. checkInnerFiles
#    reads what's inside them, so a bad script is caught there; the name alone is
#    only a small note (otherwise every web project's game.js looks suspicious)
DOUBLE_CLICK_PROGRAM_EXTS = {"exe", "com", "scr", "pif", "msi", "cpl", "jar", "lnk", "command"}
DOUBLE_CLICK_SCRIPT_EXTS = {"js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd"}

ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "zst", "tar", "iso", "dmg"}

#Word, Excel and PowerPoint files that are zips inside
OFFICE_ZIP_EXTS = {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "dotm",
                   "xltx", "xltm", "potx", "potm", "ppsx", "ppsm", "xlam", "ppam"}

#AI Citation: Claude Code wrote checkBrowserExtension
#Browser extension permissions that let it spy on or change what you do online
#(lowercase). Ex: 'cookies' can steal logins, 'nativeMessaging' can talk to a
#program on your computer, 'debugger' can read and change any page.
RISKY_EXTENSION_PERMISSIONS = {"cookies", "webrequest", "webrequestblocking", "debugger",
                               "nativemessaging", "proxy", "clipboardread", "management",
                               "history", "privacy", "desktopcapture"}
#Permissions that mean "every website"
ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
MAX_MANIFEST_SIZE = 1024 * 1024

#AI Citation: Claude Code wrote checkAltChunk
#An "altChunk" lets a Word file pull in a whole second document (an RTF, a web page,
#another .docx) when it opens. Normal documents almost never do this, but attackers
#use it to hide a dangerous RTF inside a .docx that looks clean on the outside.
#The links live in word/_rels/document.xml.rels, with a type ending in '/aFChunk'.
MAX_RELS_SIZE = 5 * 1024 * 1024

def checkAltChunk(data, allNames):
    relsNames = [n for n in allNames if n.lower().endswith("word/_rels/document.xml.rels")]
    if relsNames == []:
        return []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        info = zf.getinfo(relsNames[0])
        if info.file_size > MAX_RELS_SIZE:
            return []
        rels = zf.read(info).decode("utf-8", errors="replace")
    except Exception:
        return []
    targets = []
    for rel in re.findall(r"<Relationship\b[^>]*>", rels):
        if re.search(r'Type="[^"]*/aFChunk"', rel, re.IGNORECASE):
            target = re.search(r'Target="([^"]*)"', rel)
            targets.append(baseName(target.group(1)) if target else "?")
    if targets == []:
        return []
    return [{"title": "Hides a second document inside",
             "detail": f"It pulls another document into itself when it opens: {shortList(targets)}. Attackers use this to hide a dangerous file behind a clean-looking one.",
             "points": 25}]

#AI Citation: Claude Code wrote checkRemoteParts
#An Office file lists its parts in '.rels' files. Most point inside the file, but a
#part marked TargetMode="External" is fetched from somewhere else when it opens.
#Links you click (hyperlinks) are normal, but these kinds load and run on their own:
#  attachedTemplate: a template from the internet, which can carry macros
#                    ("template injection": the file itself looks clean)
#  oleObject:        an object from the internet (the "Follina" attack used this)
#  frame, subDocument: another page or document pulled in
#A '\\server\share' address does the same over a Windows network, and also sends
#your Windows login (hashed) to that server.
REMOTE_PART_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument")
MAX_RELS_FILES = 50

#Return a list of (type, address) for every outside part that loads by itself.
#text = the contents of one or more .rels files.
def findRemoteParts(text):
    found = []
    for rel in re.findall(r"<(?:\w+:)?Relationship\b[^>]*>", text):
        if not re.search(r'TargetMode="External"', rel, re.IGNORECASE):
            continue
        kind = re.search(r'Type="[^"]*/([A-Za-z]+)"', rel)
        target = re.search(r'Target="([^"]*)"', rel)
        if kind is None or target is None or kind.group(1).lower() not in REMOTE_PART_TYPES:
            continue
        address = target.group(1).strip().lower()
        if address.startswith(("http:", "https:", "\\\\", "mhtml:", "//", "file://\\\\", "file:////")):
            found.append((kind.group(1), target.group(1)))
    return found

#Turn what findRemoteParts found into reasons.
def remotePartReasons(found):
    if found == []:
        return []
    shown = shortList([defangUrl(address) for kind, address in found])
    #'mhtml:' or '!x-usc:' is how Follina tricked Windows into running a command
    if any("mhtml:" in a.lower() or "!x-usc:" in a.lower() for kind, a in found):
        return [{"title": "Office exploit (Follina)",
                 "detail": f"It loads an object from the internet in the special way the 'Follina' attack uses to run commands on your computer: {shown}.",
                 "points": 70}]
    return [{"title": "Loads parts from the internet",
             "detail": f"When it opens, it fetches a template or object from somewhere else: {shown}. The file looks clean, but what it downloads can carry macros or an exploit.",
             "points": 50}]

#Look through an Office zip's .rels files for parts that load from the internet.
def checkRemoteParts(data, allNames):
    if "[Content_Types].xml" not in allNames:  # not an Office file
        return []
    relsNames = sorted(n for n in allNames if n.lower().endswith(".rels"))[:MAX_RELS_FILES]
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        texts = []
        for name in relsNames:
            info = zf.getinfo(name)
            if info.file_size <= MAX_RELS_SIZE:
                texts.append(zf.read(info).decode("utf-8", errors="replace"))
    except Exception:
        return []
    return remotePartReasons(findRemoteParts("\n".join(texts)))

#AI Citation: Claude Code wrote checkEmbeddedObjects
#Office files keep embedded things in an 'embeddings/' folder. Charts are normal:
#their data is saved as 'Microsoft_Excel_Worksheet.xlsx' or similar. The old-style
#"OLE objects" (named 'oleObject1.bin') are rarer, and they're how exploits like
#the Equation Editor one get into .docx and .xlsx files. Office always names them
#'oleObject<number>.bin', so any other name was made by something other than Office.
NORMAL_EMBEDDED_PART = r"microsoft_[a-z0-9_]+\.(xlsx|xlsm|xlsb|docx|docm|pptx|pptm|sldx|vsdx)"
OLE_OBJECT_PART = r"oleobject[0-9]+\.bin"

#Each OLE object also has a "ProgID" in the document saying what kind of thing it
#is. Reports often paste in an Excel table, a Visio drawing or a chart, which are
#harmless kinds. Exploits use other kinds (like 'Package', or 'Equation.3' for the
#Equation Editor bug), or none at all. (Macro-enabled kinds like
#'Excel.SheetMacroEnabled.12' don't match these on purpose.)
SAFE_OLE_KINDS = (r"(excel\.(sheet|chart)|word\.(document|picture)|powerpoint\.(show|slide)"
                  r"|visio\.drawing|msgraph\.chart|acroexch\.document|paint\.picture"
                  r"|equation\.dsmt)(\.[a-z0-9]+)?")
OLE_KIND_PARTS = ("word/", "xl/worksheets/", "ppt/slides/")   # where objects are placed

#Return the ProgIDs of the objects placed in an Office file's pages and sheets.
def oleObjectKinds(data, allNames):
    names = [n for n in allNames if n.lower().startswith(OLE_KIND_PARTS)
             and n.lower().endswith(".xml")][:MAX_RELS_FILES]
    kinds = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        for name in names:
            info = zf.getinfo(name)
            if info.file_size <= MAX_RELS_SIZE:
                text = zf.read(info).decode("utf-8", errors="replace")
                kinds += re.findall(r'progid="([^"]{1,100})"', text, re.IGNORECASE)
    except Exception:
        return []
    return kinds

def checkEmbeddedObjects(data, allNames):
    if "[Content_Types].xml" not in allNames:  # not an Office file
        return []
    objects = []
    oddNames = []
    for name in allNames:
        if "/embeddings/" not in name.lower() or name.endswith("/"):
            continue
        base = baseName(name)
        if re.fullmatch(NORMAL_EMBEDDED_PART, base.lower()):
            continue                         # chart data: normal
        objects.append(base)
        if not re.fullmatch(OLE_OBJECT_PART, base.lower()):
            oddNames.append(base)
    reasons = []
    if objects != []:
        kinds = oleObjectKinds(data, allNames)
        safeKinds = (kinds != [] and oddNames == []
                     and all(re.fullmatch(SAFE_OLE_KINDS, k.lower()) for k in kinds))
        if safeKinds:
            reasons.append({"title": "Contains an embedded object",
                            "detail": f"It has embedded objects of normal kinds ({shortList(sorted(set(kinds)))}), like a table or drawing pasted into a report.",
                            "points": 5})
        else:
            reasons.append({"title": "Contains an embedded object",
                            "detail": f"It has an old-style embedded object: {shortList(sorted(objects))}. Most documents don't, and it's how Office exploits get inside .docx and .xlsx files.",
                            "points": 25})
    if oddNames != []:
        reasons.append({"title": "Strangely named embedded object",
                        "detail": f"An embedded object has a name Office never uses: {shortList(sorted(oddNames))}. Something other than Office put it there.",
                        "points": 15})
    return reasons

#A zip with a manifest.json is a browser extension. Installing one from a zip skips
#the web store's safety review, which is how fake "PDF converter" or "AI helper"
#extensions steal logins. helpers = the programs and scripts in the same zip.
#Returns a list of reasons (could be empty).
def checkBrowserExtension(data, allNames, helpers):
    manifestNames = [name for name in allNames if baseName(name).lower() == "manifest.json"]
    if manifestNames == []:
        return []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        info = zf.getinfo(min(manifestNames, key=len))   # the one nearest the top
        if info.file_size > MAX_MANIFEST_SIZE:
            return []
        manifest = json.loads(zf.read(info).decode("utf-8-sig", errors="replace"))
    except Exception:                        # can't read it, or it isn't JSON
        return []
    if not isinstance(manifest, dict) or "manifest_version" not in manifest:
        return []                            # some other kind of manifest.json

    #every permission it asks for, plus the sites its scripts run on
    asked = []
    for key in ("permissions", "optional_permissions", "host_permissions"):
        if isinstance(manifest.get(key), list):
            asked += [str(p).lower() for p in manifest[key]]
    if isinstance(manifest.get("content_scripts"), list):
        for script in manifest["content_scripts"]:
            if isinstance(script, dict) and isinstance(script.get("matches"), list):
                asked += [str(m).lower() for m in script["matches"]]
    risky = [p for p in asked if p in RISKY_EXTENSION_PERMISSIONS]
    allSites = any(p in ALL_SITES for p in asked)
    #helpers that aren't the extension's own web scripts (.js runs in the browser)
    outsideHelpers = [h for h in helpers if not h.lower().endswith(".js")]

    reasons = [{"title": "Browser extension",
                "detail": "It's a browser extension. Installing one from a file skips the web store's safety review, a common way fake extensions get in.",
                "points": 15}]
    if "nativemessaging" in risky and outsideHelpers != []:
        reasons.append({"title": "Extension runs programs on your computer",
                        "detail": f"The extension can talk to a program outside the browser, and the zip includes one: {shortList(outsideHelpers)}.",
                        "points": 50})
    elif risky != [] and allSites:
        reasons.append({"title": "Extension can watch every site",
                        "detail": f"It runs on every website and asks for powerful permissions: {shortList(sorted(set(risky)))}.",
                        "points": 30})
    #even without every site, the 'cookies' permission lets it copy your logins
    #for the sites it does have, so a thief can sign in as you without a password
    elif "cookies" in risky:
        reasons.append({"title": "Extension can read your logins",
                        "detail": "It asks for the 'cookies' permission, which lets it copy the saved logins for sites you're signed in to. Stealing these lets someone use your accounts without your password.",
                        "points": 20})
    return reasons

#works on each individual file inside the zip; returns the last part of a path inside a zip
#ex: 'folder/sub/invoice.pdf.exe' gives 'invoice.pdf.exe'
def baseName(path):
    #windows uses a backslash, so we convert to forward slash
    return path.replace("\\", "/").split("/")[-1]

#takes a list of filenames and joins up to 3 of them with commas; if there are more
#than 3, it adds "and N more" instead of listing them all (warning message)
def shortList(names):
    text = ", ".join(names[:3])
    if len(names) > 3:
        text += f", and {len(names) - 3} more"
    return text

#when a Mac zips 'hey/a.png', it also adds a hidden '__MACOSX/hey/._a.png' that only
#holds Mac info (like icons). returns True only if the name is one of those AND its
#real file is in the zip too, so a virus can't hide by using a name like '._virus.exe'
def isMacSidecar(name, allNames):
    if not name.startswith("__MACOSX/"):
        return False
    rest = name[len("__MACOSX/"):]           # 'hey/._a.png'
    base = baseName(rest)                    # '._a.png'
    if not base.startswith("._"):
        return False
    folder = rest[:len(rest) - len(base)]    # 'hey/'
    return folder + base[2:] in allNames     # is 'hey/a.png' in the zip?

#Words in file names that fake "free" software uses: cracks and keygens unlock paid
#apps, and a 'PASSWORD' file next to a locked archive is so the victim can unlock
#the malware that scanners couldn't check. ('_' and '-' count as spaces.)
LURE_WORDS = ["crack", "keygen", "activator", "kmspico", "full version", "free download",
              "download for windows"]
#only in a name that isn't a program, like 'PASSWORD - 2026.txt' (so a password
#manager's 'PasswordSafe.exe' doesn't count)
PASSWORD_HINT_WORDS = ["password", "passcode", "pass code"]

def isLureName(name):
    text = name.lower().replace("_", " ").replace("-", " ")
    text = " ".join(text.split())            # 'PASS  Code' -> 'pass code'
    if any(word in text for word in LURE_WORDS):
        return True
    exts = getExtensions(name)
    isProgramName = exts != [] and exts[-1] in PROGRAM_EXTS | {"dll"}
    return not isProgramName and any(word in text for word in PASSWORD_HINT_WORDS)

#look inside a zip and return a list of reasons about the files it contains; only 
#runs on files that really are zips. depth and budget come from analyzeFile and are
#passed on when the files inside are analyzed (see checkInnerFiles)
def checkZipContents(data, depth=0, budget=None, filename=""):
    if detectRealType(data) != "zip":
        return []
    if budget is None:
        budget = newBudget()

    entries = listZipEntries(data)
    exts = getExtensions(filename)
    if entries is None and exts != [] and exts[-1] in OFFICE_ZIP_EXTS:
        #Word and Excel quietly repair a broken file and open it anyway, while many
        #scanners give up on it, so attackers break Office files on purpose
        return [{"title": "Damaged Office file",
                 "detail": f"It's named .{exts[-1]}, but its insides are deliberately broken. Office repairs and opens files like this while many virus scanners give up, which is a known trick.",
                 "points": 40}]
    if entries is None:
        return [{"title": "Damaged or unusual zip",
                 "detail": "It starts like a zip, but its list of contents can't be read.",
                 "points": 10}]

    programs = []
    scripts = []
    disguised = []
    encrypted = []
    escaping = []
    archives = []
    shortcuts = []                           # .lnk files (see below)
    oddNames = []                            # names with hidden or look-alike letters
    lureNames = []                           # 'crack', 'keygen', 'PASSWORD.txt'...

    allNames = set()
    for name, isEncrypted in entries:
        allNames.add(name)

    for name, isEncrypted in entries:
        #'../', a leading '/', or a Windows drive like 'C:/' lets a file land outside
        #the folder it's unzipped to (checked first so nothing can skip it)
        path = name.replace("\\", "/")
        startsWithDrive = len(path) >= 2 and path[0].isalpha() and path[1] == ":"
        if path.startswith("/") or startsWithDrive or ".." in path.split("/"):
            escaping.append(name)

        #a Mac app is really a folder ending in .app, so its files have no
        #extension; flag the app itself once
        for part in path.split("/")[:-1]:
            if part.lower().endswith(".app") and part not in programs:
                programs.append(part)

        if name.endswith("/"):           # folders have no contents of their own
            continue
        base = baseName(name)
        if isMacSidecar(name, allNames):
            continue
        exts = getExtensions(base)

        #('not in' = the same name in two folders is only listed once)
        if isLureName(base) and base not in lureNames:
            lureNames.append(base)
        if hasHiddenChars(base) and base not in oddNames:
            oddNames.append(base)
        if checkDoubleExtension(base) is not None or hasFlipChar(base):
            if base not in disguised:
                disguised.append(base)
        elif exts != [] and exts[-1] == "lnk":
            if base not in shortcuts:
                shortcuts.append(base)
        elif exts != [] and exts[-1] in DOUBLE_CLICK_PROGRAM_EXTS:
            if base not in programs:
                programs.append(base)
        elif exts != [] and exts[-1] in DOUBLE_CLICK_SCRIPT_EXTS:
            if base not in scripts:
                scripts.append(base)
        if exts != [] and exts[-1] in ARCHIVE_EXTS and base not in archives:
            archives.append(base)
        if isEncrypted:
            encrypted.append(base)

    reasons = []
    if disguised != []:
        reasons.append({"title": "Disguised program inside",
                        "detail": f"The zip holds a program pretending to be a document: {shortList(disguised)}.",
                        "points": 60})
    if programs != []:
        reasons.append({"title": "Contains programs",
                        "detail": f"The zip holds files that run when opened: {shortList(programs)}.",
                        "points": 20})
    #a shortcut (.lnk) can run any command when it's double-clicked, and people
    #don't zip up shortcuts to share them (a shortcut only points to a file on your
    #own computer). Zipped shortcuts are one of the most common ways malware is sent
    if shortcuts != []:
        reasons.append({"title": "Contains a shortcut",
                        "detail": f"The zip holds a Windows shortcut, which can run any command when it's opened: {shortList(shortcuts)}. People don't share real shortcuts this way, but malware emails often do.",
                        "points": 35})
    #only counted when there's something to run or unlock next to it: a zip of
    #notes with 'password' in a name isn't a warning sign on its own
    if lureNames != [] and (programs != [] or encrypted != [] or archives != []):
        reasons.append({"title": "Pirated-software bait",
                        "detail": f"It holds files with names like {shortList(lureNames)}, next to a program or locked archive. Fake cracks, keygens and \"the password is in the file\" downloads are one of the most common ways info-stealing malware spreads.",
                        "points": 25})
    if oddNames != []:
        reasons.append({"title": "Names with hidden or look-alike letters",
                        "detail": f"Some names have invisible characters or fancy look-alike letters: {shortList([revealHiddenChars(n) for n in oddNames])}. Real files never need these; malware uses them to slip past filters.",
                        "points": 30})
    #10 points keeps a zip of clean scripts below "suspicious"; a script with bad
    #contents gets its own, bigger warning from checkInnerFiles ("Problems found inside")
    if scripts != []:
        reasons.append({"title": "Contains scripts",
                        "detail": f"The zip holds scripts that can run on Windows when double-clicked: {shortList(scripts)}.",
                        "points": 10})
    if escaping != []:
        reasons.append({"title": "Files that escape the folder",
                        "detail": f"Some files try to unzip outside their folder: {shortList(escaping)}.",
                        "points": 30})
    if encrypted != []:
        reasons.append({"title": "Password-protected files",
                        "detail": f"{len(encrypted)} file(s) are locked with a password, so virus scanners can't look inside.",
                        "points": 15})
    if archives != []:
        reasons.append({"title": "Archive inside an archive",
                        "detail": f"The zip holds other archives, which can be used to hide files: {shortList(archives)}.",
                        "points": 5})

    #a browser extension: what it's allowed to do comes from its manifest.json
    reasons.extend(checkBrowserExtension(data, allNames, programs + scripts))

    #a Word file that pulls a whole second document (like an RTF) into itself
    reasons.extend(checkAltChunk(data, allNames))

    #an Office file with an old-style embedded object (where Office exploits hide)
    reasons.extend(checkEmbeddedObjects(data, allNames))

    #an Office file that loads a template or object from the internet when it opens
    reasons.extend(checkRemoteParts(data, allNames))

    #now look at what's actually INSIDE each file, not just its name
    reasons.extend(checkInnerFiles(data, depth, budget, allNames))
    return reasons

#A "zip bomb" is a tiny zip that unzips into something enormous (like 10 KB that
#becomes 10 GB) to crash scanners. Real files rarely shrink more than about 20x.
ZIP_BOMB_RATIO = 100                     # unzipped size / zipped size
ZIP_BOMB_MIN_SIZE = 10 * 1024 * 1024     # only count it if it unzips to 10 MB+

#Used to sort the problems list: each problem is (score, name, results).
def problemScore(problem):
    return problem[0]

#Unzip each file inside the zip (in memory, never saved or run) and analyze it with
#analyzeFile: the recursion. A zip inside the zip gets unzipped the same way, up to
#MAX_ZIP_DEPTH levels deep. Returns a list of reasons (could be empty).
def checkInnerFiles(data, depth, budget, allNames):
    if depth >= MAX_ZIP_DEPTH:               # deep enough: don't open any more zips
        budget["tooDeep"] = True
        return []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))   # open the zip from memory
    except Exception:                        # Python can't open it: nothing more to do
        return []

    problems = []                            # (score, name, the inner file's results)
    bombs = []                               # names of possible zip bombs
    unreadable = []                          # programs zipped in a way we can't unzip
    for info in zf.infolist():               # every file in the zip
        name = info.filename
        if info.is_dir() or isMacSidecar(name, allNames):   # folders and Mac extras
            continue
        if info.flag_bits & 1:               # password-protected: can't read it
            continue                         # (already flagged by the name checks)
        base = baseName(name)
        if base.lower() == "vbaproject.bin": # Office macros: checkMacros already
            continue                         # read these for the file around them

        #a zip bomb: unzips to something huge compared to its zipped size
        if (info.file_size >= ZIP_BOMB_MIN_SIZE and
            info.file_size > ZIP_BOMB_RATIO * max(info.compress_size, 1)):
            bombs.append(base)
            continue                         # never unzip it
        if info.file_size > MAX_INNER_FILE_SIZE:   # too big to unzip safely
            budget["ranOut"] = True
            continue

        #out of budget: skip this file
        scanCost = min(info.file_size, SCAN_START + SCAN_END)  # what the slow checks read
        if budget["files"] <= 0:             # no files left at all: stop here
            budget["ranOut"] = True
            break
        if budget["scanBytes"] < scanCost:   # not enough left for THIS file, but a
            budget["ranOut"] = True          # smaller file after it might still fit,
            continue                         # so keep going instead of stopping
        budget["files"] -= 1
        budget["scanBytes"] -= scanCost

        try:
            #read at most the limit + 1 byte, in case the zip lies about the size
            with zf.open(info) as f:
                inner = f.read(MAX_INNER_FILE_SIZE + 1)
        except NotImplementedError:          # a compression method Python can't read
            exts = getExtensions(base)
            if exts != [] and exts[-1] in DOUBLE_CLICK_PROGRAM_EXTS and base not in unreadable:
                unreadable.append(base)
            continue
        except Exception:                    # broken in some other way
            continue
        if len(inner) > MAX_INNER_FILE_SIZE:
            budget["ranOut"] = True
            continue

        #the recursion: analyze the inner file exactly like an uploaded one, one level deeper
        result = analyzeFile(base, inner, depth + 1, budget)
        #only files that are at least "suspicious" on their own count, so a zip of
        #normal programs, each with a small warning or two, isn't scarier than any
        #file in it
        if result["score"] >= SUSPICIOUS_SCORE:
            problems.append((result["score"], base, result))

    reasons = []
    if bombs != []:
        reasons.append({"title": "Possible zip bomb",
                        "detail": f"Some files unzip to a huge size to crash scanners: {shortList(bombs)}.",
                        "points": 30})
    #Windows can unzip a few unusual compression methods that many scanners can't,
    #so malware zips its program that way to get it past them unchecked
    if unreadable != []:
        reasons.append({"title": "Program zipped so scanners can't open it",
                        "detail": f"A program in the zip uses an unusual compression method that scanners (including Cheztrap) can't unpack: {shortList(unreadable)}. Malware does this so nobody checks the program before it runs.",
                        "points": 30})
    if problems != []:
        #worst file first. Sort by the score only: sorting the whole tuple would
        #compare the result dictionaries when two files have the same score and
        #name (like 'a/evil.jpg' and 'b/evil.jpg'), and Python can't compare
        #dictionaries with '<', so the whole scan crashed
        problems.sort(key=problemScore, reverse=True)
        #describe each file by its worst reason, Ex: 'report.pdf (Program in disguise)'
        described = []
        for score, base, result in problems:
            worst = result["reasons"][0]
            for reason in result["reasons"]:     # find the reason worth the most points
                if reason["points"] > worst["points"]:
                    worst = reason
            if "inside" in worst:            # the worst problem is in a zip inside this zip,
                #so show the path to it, Ex: 'inner.zip/report.pdf (Program in disguise)'
                described.append(f"{base}/{worst['inside']}")
            else:
                described.append(f"{base} ({worst['title']})")
        #the zip is as dangerous as the worst file inside it
        reasons.append({"title": "Problems found inside",
                        "detail": f"Cheztrap unzipped the files and found: {shortList(described)}.",
                        "points": problems[0][0],
                        "inside": described[0]})     # the worst file, for the zip around this one
    #only the top-level zip reports these, so they aren't repeated for every zip inside
    #normal people almost never put a zip in a zip in a zip; it's a trick to tire out
    #scanners so the malware at the bottom is never looked at
    if depth == 0 and budget["tooDeep"]:
        reasons.append({"title": "Zips hidden many layers deep",
                        "detail": f"It has zips inside zips more than {MAX_ZIP_DEPTH} levels deep, a trick to get past virus scanners.",
                        "points": 25})
    if depth == 0 and budget["ranOut"]:
        reasons.append({"title": "Not everything was checked",
                        "detail": "Some files inside were too big, too many, or too deep to unzip, so only their names were checked.",
                        "points": 0})
    return reasons


#AI Citation: Claude Code wrote Check 7
################################################################################
# Check 7: suspicious text (web addresses, IP addresses, rules.txt)
################################################################################
#Return a list of every run of minLen or more readable characters in the data.
#Programs store their text (like web addresses) as plain bytes, so this finds that
#text even inside a file that isn't a text file.
#Ex: b"\x00\x01http://evil.com\x00ab\x00" gives ["http://evil.com"] ("ab" is too short)
#
#How the pattern reads: [\x20-\x7e] = one readable character (byte 32 to 126:
#letters, digits, symbols, space), and {4,} = 4 or more of them in a row.
#re.findall does the byte-by-byte walk in fast C code instead of a Python loop
#(about 50x faster), so even a 50 MB file is searched in about a second.
def extractStrings(data, minLen=4):
    pattern = rb"[\x20-\x7e]{%d,}" % minLen
    return [run.decode("ascii") for run in re.findall(pattern, data)]

#Return a list of every "wide" readable string in the data.
#Windows programs often store text as UTF-16, where every letter is followed by a
#zero byte, so extractStrings can't see it (each letter looks like a run of 1).
#Ex: b"h\x00t\x00t\x00p\x00" gives ["http"]
#
#How the pattern reads: [\x20-\x7e]\x00 = one readable character followed by a
#zero byte, and (?:...){4,} = 4 or more of those pairs in a row.
#run[::2] then keeps every other byte (the letters) and drops the zeros.
def extractWideStrings(data, minLen=4):
    pattern = rb"(?:[\x20-\x7e]\x00){%d,}" % minLen
    return [run[::2].decode("ascii") for run in re.findall(pattern, data)]

URL_STOP_CHARS = " \"'<>()[]{},;"            # characters that end a web address (',' and ';' too,
                                             # so 'http://1.2.3.4;' gives 'http://1.2.3.4')

#Return every web address found inside the string s.
#Ex: 'go to http://evil.com/a.exe now' gives ['http://evil.com/a.exe']
#
#How the pattern reads: (?:https?|ftp):// = 'http://', 'https://' or 'ftp://',
#then [^...]+ = one or more characters that aren't a stop character (so a bare
#'http://' with nothing after it doesn't count). re.IGNORECASE finds 'HTTP://' too.
URL_PATTERN = r"(?:https?|ftp)://[^" + re.escape(URL_STOP_CHARS) + r"]+"

#A web address at the end of a sentence picks up the punctuation after it
#(Ex: 'visit http://evil.com/x.' would give 'http://evil.com/x.'), so these are
#cut off the end. They can't be stop characters, since '.' and ':' are also
#used in the middle of addresses ('evil.com', ':8000').
URL_TRAILING_CHARS = ".:!?"

#A real server name: letters/digits/dashes in parts joined by dots, ending in a
#part of 2+ letters (like '.com' or '.uk'). Ex: 'evil.com' and 'a.b-c.org' match,
#but 'H' and 'I9' don't.
HOST_NAME_PATTERN = r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}"

#Return True if host looks like a real server: a name like 'evil.com', an IP
#address, or 'localhost'. Programs are full of random bytes, and sometimes
#'https://' happens to be followed by junk like 'H' or 'I9', which isn't a server.
def isRealHost(host):
    return (host == "localhost" or isIpAddress(host) or
            re.fullmatch(HOST_NAME_PATTERN, host) is not None)

def findUrls(s):
    urls = []
    for url in re.findall(URL_PATTERN, s, re.IGNORECASE):
        url = url.rstrip(URL_TRAILING_CHARS)
        if url.endswith("//"):               # nothing left after 'http://': skip it
            continue
        if isRealHost(getHost(url)):         # skip junk like 'https://H'
            urls.append(url)
    return urls

################################################################################
# Check 7 (continued): Aho-Corasick, find many words in a text in ONE pass
################################################################################
#
#The simple way to find 100 words is to search the text 100 times. Aho-Corasick
#searches it once, no matter how many words there are.
#
#Step 1, the word tree: every word is a path from the root, one letter per step.
#Words that start the same share the start of their path. Each spot in the tree
#is a "state" (a number), and the root is state 0.
#
#  words: "he", "hers", "she" (added in that order)
#
#      (0) --h--> (1) --e--> (2)* --r--> (3) --s--> (4)*      * = a word ends here
#       |                                                         (2) = "he"
#       +--s--> (5) --h--> (6) --e--> (7)*                        (4) = "hers"
#                                                                 (7) = "she"
#
#Step 2, fallback links: say we've read "sh" (state 6) and the next letter isn't
#'e'. Instead of starting over, we jump to the longest END of "sh" that is also
#the START of some word: "h" (state 1). The fallback of 6 is 1. Then we never
#have to back up and re-read letters.
#
#Fallbacks also catch words hidden inside other words: reaching "she" (state 7)
#means we also just read "he", because the fallback of 7 is 2 ("he"). So each
#state's word list includes the words of its fallback.
#
#Step 3, the search: read the text one letter at a time, following the tree
#(and fallbacks when the next letter isn't there). Whenever the state has words,
#those words were just found.

#Build the Aho-Corasick tree for a list of words. Returns (children, fallback, ends):
#  children[state] = {letter: next state}   the tree's arrows
#  fallback[state] = state to jump to when the next letter has no arrow
#  ends[state]     = list of the words that have just been found at this state
#Ex: buildMatcher(["he", "she"]) gives 6 states: root, h, he, s, sh, she
def buildMatcher(words):
    children = [{}]                          # state 0 (the root) starts with no arrows
    fallback = [0]
    ends = [[]]

    #step 1: add each word to the tree, making new states where needed
    for word in words:
        state = 0                            # every word starts at the root
        for letter in word:
            if letter not in children[state]:          # no arrow for this letter yet...
                children.append({})                    # ...so make a new state
                fallback.append(0)
                ends.append([])
                children[state][letter] = len(children) - 1
            state = children[state][letter]            # follow the arrow
        ends[state].append(word)             # the word ends at the last state

    #step 2: find each state's fallback, going level by level (breadth-first
    #search), since a state's fallback is always on a higher level than it is.
    #States one step from the root fall back to the root (already 0).
    queue = list(children[0].values())
    i = 0                                    # the next state in the queue to handle
    while i < len(queue):
        state = queue[i]
        i += 1
        for letter, child in children[state].items():
            queue.append(child)
            #walk the parent's fallbacks until one has an arrow for this letter
            #(or we reach the root, which is where you start over)
            f = fallback[state]
            while f != 0 and letter not in children[f]:
                f = fallback[f]
            fallback[child] = children[f].get(letter, 0)
            #words found at the fallback are also found here ("he" inside "she")
            ends[child] = ends[child] + ends[fallback[child]]
    return children, fallback, ends

#Read the text once and return every word from the matcher found in it, in the
#order they were first found (each word listed once).
#Ex: with the words "he", "she", "hers": findMatches(matcher, "ushers")
#    gives ["she", "he", "hers"]
def findMatches(matcher, text):
    children, fallback, ends = matcher
    found = []
    seen = set()
    state = 0
    for letter in text:
        #no arrow for this letter: follow fallbacks until there is one (or root)
        while state != 0 and letter not in children[state]:
            state = fallback[state]
        state = children[state].get(letter, 0)
        for word in ends[state]:             # usually empty, so this is quick
            if word not in seen:
                seen.add(word)
                found.append(word)
    return found

#Where the rules live: next to this file (like known_hashes.txt).
RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.txt")

#Read rules.txt (see the notes at its top) and return a list of groups, each a
#dictionary: {"title", "points", "who", "detail", "words"}.
#who = "all", "programs" (only files that can run), or "pdf" (only real PDFs).
#Words are lowercased, since the search ignores capital letters.
def loadRules(path):
    groups = []
    if not os.path.exists(path):             # no rules file: no rules
        return groups
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line == "" or line.startswith("#"):     # blank line or note
                continue
            if line.startswith("[") and line.endswith("]"):    # a new group
                parts = [part.strip() for part in line[1:-1].split("|")]
                groups.append({"title": parts[0],
                               "points": int(parts[1]),
                               "who": parts[2].lower(),
                               "detail": parts[3],
                               "words": []})
            elif groups != []:               # a word in the latest group
                groups[-1]["words"].append(line.lower())
    return groups

#Loaded once when the app starts, like KNOWN_HASHES. (Restart after editing rules.txt.)
RULE_GROUPS = loadRules(RULES_PATH)

#Build one matcher with every word from every group, so one pass finds them all.
def buildRuleMatcher(groups):
    allWords = []
    for group in groups:
        for word in group["words"]:
            if word not in allWords:         # a word can be in more than one group
                allWords.append(word)
    return buildMatcher(allWords)

RULE_MATCHER = buildRuleMatcher(RULE_GROUPS)

#Return True if a rule group should be checked for this file:
#  "all"      = every file
#  "programs" = only files that can run (so "edit your crontab" in a how-to guide
#               isn't flagged)
#  "pdf"      = only real PDFs (so a web page with a folder named '/javascript/'
#               isn't flagged)
def groupApplies(group, program, isPdf, isMacro=False):
    if group["who"] == "programs":
        return program
    if group["who"] == "pdf":
        return isPdf
    if group["who"] == "macros":
        return isMacro
    return True                              # "all" (or anything else)

#Search the strings for every rule word at once, and return a reason for each
#group that had a match (only groups that apply to this kind of file).
def checkRules(strings, program, isPdf=False, isMacro=False):
    groups = [g for g in RULE_GROUPS if groupApplies(g, program, isPdf, isMacro)]
    if groups == []:                         # nothing applies, so skip the search
        return []
    #'\n' between strings so a word can't match across two separate strings
    text = "\n".join(strings).lower()
    found = findMatches(RULE_MATCHER, text)

    reasons = []
    for group in groups:
        groupFound = [word for word in found if word in group["words"]]
        if groupFound != []:
            reasons.append({"title": group["title"],
                            "detail": f"{group['detail']}: {shortList(groupFound)}.",
                            "points": group["points"]})
    return reasons

#AI Citation: Claude Code wrote checkStealerTargets
#Info-stealers grab the saved passwords, cookies and crypto wallets of many apps at
#once, so they contain the file paths of all of them. A browser can mention its own
#files (or another browser's, to import bookmarks), but no normal program reaches
#into browsers AND wallets AND chat apps. Each word points to the app it belongs to.
#(Paths use '\', and '/' is turned into '\' before searching.)
STEALER_TARGETS = {
    "google\\chrome\\user data": "Chrome", "microsoft\\edge\\user data": "Edge",
    "brave-browser\\user data": "Brave", "opera software\\opera": "Opera",
    "yandex\\yandexbrowser": "Yandex", "mozilla\\firefox\\profiles": "Firefox",
    "logins.json": "Firefox", "key4.db": "Firefox",
    "wallet.dat": "crypto wallets", "exodus.wallet": "Exodus wallet",
    "electrum\\wallets": "Electrum wallet", "atomic\\local storage": "Atomic wallet",
    "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask",   # MetaMask's extension ID
    "telegram desktop": "Telegram", "discord\\local storage": "Discord",
    "loginusers.vdf": "Steam", "recentservers.xml": "FileZilla",
    "sitemanager.xml": "FileZilla",
}
BROWSERS = {"Chrome", "Edge", "Brave", "Opera", "Yandex", "Firefox"}
MIN_STEALER_APPS = 3                         # apps whose secret files it mentions

#Return a list with one reason if the program reaches into the saved logins of
#several different apps, including at least one that isn't a browser.
def checkStealerTargets(strings, program):
    if not program:
        return []
    text = "\n".join(strings).lower().replace("/", "\\")
    apps = []
    for word, app in STEALER_TARGETS.items():
        if word in text and app not in apps:
            apps.append(app)
    others = [app for app in apps if app not in BROWSERS]
    if len(apps) < MIN_STEALER_APPS or others == []:
        return []
    return [{"title": "Steals saved passwords",
             "detail": f"It looks for the saved logins, cookies or wallets of {len(apps)} different apps: {shortList(apps)}. Normal programs never reach into other apps' secrets like this; info-stealing malware does.",
             "points": 60}]

################################################################################
# Check 7 (continued): web addresses and IP addresses
################################################################################
#Companies that sign programs. A signed program (most real software) contains
#their web addresses so Windows/Mac can check the signature, like
#'http://ocsp.digicert.com', so those addresses aren't a warning sign.
CERTIFICATE_SITES = ["digicert.com", "verisign.com", "symantec.com", "symcb.com",
                     "symcd.com", "thawte.com", "geotrust.com", "sectigo.com",
                     "comodoca.com", "usertrust.com", "globalsign.com", "globalsign.net",
                     "entrust.net", "godaddy.com", "starfieldtech.com", "identrust.com",
                     "letsencrypt.org", "lencr.org", "microsoft.com", "apple.com"]

#Return the server name (host) of a web address, in lowercase.
#Ex: 'http://45.33.12.7:80/a.exe' gives '45.33.12.7'
#A web address can start with 'name:password@' before the real server, and
#everything before the '@' is ignored by the browser. So
#'http://microsoft.com:80@evil.com/x' really goes to evil.com, not microsoft.com,
#and the host is whatever comes AFTER the last '@'.
def getHost(url):
    rest = url.split("://", 1)[1]            # 'microsoft.com:80@evil.com/x'
    for stop in "/?#":                       # the server part ends at the first / ? or #
        rest = rest.split(stop)[0]           # 'microsoft.com:80@evil.com'
    rest = rest.split("@")[-1]               # drop the 'name:password@' part: 'evil.com'
    return rest.split(":")[0].lower()        # drop the ':port' part

#Return True if the web address belongs to one of the CERTIFICATE_SITES.
#Ex: 'http://ocsp.digicert.com0' gives True ('ocsp.' is part of digicert.com)
def isCertificateUrl(url):
    host = getHost(url)                      # 'ocsp.digicert.com0'
    for site in CERTIFICATE_SITES:
        #the site itself, or a part of it like 'ocsp.digicert.com'; in signed
        #programs the address is often followed by a stray '0', so allow that too
        for ending in [site, site + "0"]:
            if host == ending or host.endswith("." + ending):
                return True
    return False

#Return True if s is an IP address: 4 numbers from 0 to 255 joined by dots.
#Ex: '45.33.12.7' gives True, '1.2.3' and '999.1.1.1' give False
def isIpAddress(s):
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3 or int(part) > 255:
            return False
    return True

#Return True if the IP address isn't an outside server, so it isn't shady:
#  0.x and 127.x         = this computer
#  10.x, 192.168.x, 172.16.x to 172.31.x = home/school network
#  169.254.x             = a computer that couldn't get an address
#  224.x and up          = special addresses, like 255.255.255.0 (a network
#                          setting that shows up in lots of normal programs)
#  x.x.x.0 and x.x.x.255 = a whole network, not one server. This also skips
#                          version numbers like '6.0.0.0' and '1.0.0.0', which are
#                          inside almost every Windows program
#Ex: '192.168.1.5' gives True, '45.33.12.7' gives False
def isLocalIp(ip):
    nums = [int(part) for part in ip.split(".")]
    first, second, last = nums[0], nums[1], nums[3]
    if first in (0, 10, 127) or first >= 224:
        return True
    if last == 0 or last == 255:
        return True
    if first == 192 and second == 168:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    if first == 169 and second == 254:
        return True
    return False

#Return True if a web address's host is this computer or the local network:
#'localhost' or a local IP address. Ex: '127.0.0.1' and 'localhost' give True,
#'45.33.12.7' and 'google.com' give False
def isLocalHost(host):
    host = host.lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    return isIpAddress(host) and isLocalIp(host)

#Public DNS servers: the "phone books" of the internet that turn names like
#google.com into IP addresses. Browsers and operating systems list them so you
#can pick one in the settings (Chrome has 40+ of them), so they're not a warning
#sign. Malware connects to its own servers, not these.
PUBLIC_DNS_SERVERS = {
    "8.8.8.8", "8.8.4.4",                                        # Google
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",   # Cloudflare
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10",  # Quad9
    "9.9.9.11", "149.112.112.11",
    "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",  # OpenDNS
    "185.228.168.9", "185.228.169.9", "185.228.168.10", "185.228.169.11",    # CleanBrowsing
    "185.228.168.168", "185.228.169.168",
    "94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16",  # AdGuard
    "75.75.75.75", "75.75.76.76",                                # Comcast
    "68.105.28.11", "68.105.28.12",                              # Cox
    "185.222.222.222", "45.11.45.11",                            # DNS.SB
    "193.17.47.1", "185.43.135.1",                               # CZ.NIC
    "86.54.11.1", "86.54.11.201",                                # DNS4EU
}

#Finds 4 groups of digits joined by dots, like '45.33.12.7':
#  (?<![A-Za-z0-9.])  not right after a letter, digit or dot (so not 'v1.2.3.4')
#  \d+(?:\.\d+){3}    digits, then 3 more '.digits'
#  (?!\d|\.\d|[A-Za-z_-])  not followed by more digits (so not the version
#                     '1.2.3.4.5'), or by a letter or dash (so not the version
#                     '1.3.2.1-beta' or '1.2.3.4a')
IP_PATTERN = r"(?<![A-Za-z0-9.])\d+(?:\.\d+){3}(?!\d|\.\d|[A-Za-z_-])"

#Return every IP address written on its own in the string s (not inside a web
#address, and not part of a longer number like the version '1.2.3.4.5').
#Ex: 'connect 45.33.12.7 port 4444' gives ['45.33.12.7']
def findIps(s):
    #isIpAddress also checks each number is 0-255, so '999.1.1.1' is skipped
    return [ip for ip in re.findall(IP_PATTERN, s) if isIpAddress(ip)]

#File endings that run as programs when downloaded (for linksToProgram)
DOWNLOADED_PROGRAM_EXTS = {"exe", "dll", "scr", "msi", "bat", "cmd", "ps1", "vbs", "hta",
                           "jar", "lnk", "elf", "bin", "sh"}

#Return True if a web address points to a program file.
#Ex: 'http://45.33.12.7/a/update.exe?x=1' gives True, 'http://45.33.12.7/' gives False
def linksToProgram(url):
    rest = url.split("://", 1)[1].split("?")[0].split("#")[0]
    if "/" not in rest:                      # just a server, no file
        return False
    exts = getExtensions(rest.split("/")[-1])
    return exts != [] and exts[-1] in DOWNLOADED_PROGRAM_EXTS

#A Windows program stores its version as 4 numbers, like '2.47.0.1', which looks
#exactly like an IP address. It's saved in the program's version info as the text
#'FileVersion' (or 'ProductVersion') followed by the number, so this finds those
#numbers to skip them. Ex: [..., 'FileVersion', '1.1.0.14', ...] gives {'1.1.0.14'}
VERSION_LABELS = {"FileVersion", "ProductVersion", "Assembly Version"}

def versionNumbers(wideStrings):
    versions = set()
    for i in range(len(wideStrings) - 1):
        if wideStrings[i] in VERSION_LABELS:
            versions.update(findIps(wideStrings[i + 1]))
    return versions

#Return True if the file is a program, either by its real type (magic bytes)
#or by its extension (scripts like .bat or .ps1 have no magic bytes).
def isProgram(filename, data):
    exts = getExtensions(filename)           # Ex: 'run.bat' gives ['bat']
    return (detectRealType(data) in PROGRAM_TYPES or         # really an .exe or Linux program
            (exts != [] and exts[-1] in PROGRAM_EXTS))       # or named like a script (.bat, .ps1, ...)

#In a PDF, '#' plus two hex digits inside a name stands for one letter: '#61' is
#'a' (letter number 0x61). So '/J#61vaScript' means '/JavaScript' to a PDF reader,
#but a plain search for '/javascript' misses it. Malware uses this to hide.
#Return s with every '#xx' turned back into its letter.
#Ex: '/J#61vaScript' gives '/JavaScript', '/#4c#61unch' gives '/Launch'
def decodePdfNames(s):
    #re.sub calls hexToLetter for each '#xx' found and puts in what it returns
    return re.sub(r"#([0-9A-Fa-f]{2})", hexToLetter, s)

#Turn one '#xx' match into its letter: int(hex, 16) reads the two digits as a
#hex number, and chr turns that number into a letter. Ex: '#61' gives 'a'
def hexToLetter(match):
    return chr(int(match.group(1), 16))

#AI Citation: Claude Code wrote the PDF lure checks (pdfStreams, checkPdfLure)
################################################################################
# Check 7 (continued): phishing PDFs
################################################################################
#Most malicious PDFs today don't run code. They're a single page that's really a
#picture (a fake "View document" or "Verify your account" button) plus a link to a
#bad website. Real documents have lots of text: the IRS forms in the tests draw text
#1,000-4,000 times, the phishing ones 1-7 times.
#
#A PDF's pages are usually zlib-compressed "streams", so to count text and find
#links, each stream is decompressed (in memory, with limits so a sneaky PDF can't
#blow up into gigabytes).
MAX_PDF_STREAMS = 3000
MAX_PDF_UNPACKED = 20 * 1024 * 1024          # total decompressed bytes per PDF
SHORT_PDF_PAGES = 2                          # "short" = 1 or 2 pages...
SHORT_PDF_TEXT = 30                          # ...that draw text fewer than 30 times

#Return the PDF's decompressed streams as one bytes object.
def pdfStreams(data):
    pieces = []
    total = 0
    count = 0
    for match in re.finditer(rb"stream\r?\n", data):
        if count >= MAX_PDF_STREAMS or total >= MAX_PDF_UNPACKED:
            break
        count += 1
        start = match.end()
        end = data.find(b"endstream", start)
        if end == -1:
            break
        try:
            #max_length stops a "PDF bomb" from unpacking into something huge
            piece = zlib.decompressobj().decompress(data[start:end], MAX_PDF_UNPACKED - total)
        except Exception:                    # not zlib (an image, or encrypted): skip it
            continue
        pieces.append(piece)
        total += len(piece)
    return b"\n".join(pieces)

#Return a list of reasons if the PDF looks like a phishing lure (could be empty).
#These only use counts (pages, text, links), not the rules in rules.txt, since
#normal fillable forms (like IRS forms) have JavaScript inside their compressed parts.
def checkPdfLure(data):
    raw = data.decode("latin-1")
    text = decodePdfNames(raw + "\n" + pdfStreams(data).decode("latin-1"))
    pages = len(re.findall(r"/Type\s*/Page(?![A-Za-z])", text))
    textDraws = len(re.findall(r"\bT[jJ]\b", text))       # Tj and TJ draw text
    images = len(re.findall(r"/Subtype\s*/Image\b", text))
    links = len(re.findall(r"/URI(?![A-Za-z])", text))
    #an encrypted PDF scrambles its pages and link addresses, so scanners can't read
    #them (the PDF reader unlocks it by itself if there's no password)
    encrypted = "/Encrypt" in raw
    isShort = 1 <= pages <= SHORT_PDF_PAGES and (encrypted or textDraws < SHORT_PDF_TEXT)

    reasons = []
    if isShort and links > 0 and not encrypted:
        reasons.append({"title": "A picture with a link",
                        "detail": f"It's {pages} page(s) with almost no real text, plus a clickable link. Phishing PDFs are often just a picture of a button that sends you to a bad website.",
                        "points": 35})
    if isShort and encrypted and (images > 0 or links > 0):
        reasons.append({"title": "Locked short PDF",
                        "detail": f"It's a short PDF ({pages} page(s)) that's encrypted, so scanners can't read its text or where its links go. Phishing PDFs do this to hide their links.",
                        "points": 25})
    ipLinks = []
    programLinks = []
    hiddenLink = False
    for target in re.findall(r"/URI\s*\(([^)]{1,500})\)", text):
        #a PDF can write any letter as '\' plus 3 digits ('\072' is ':'), which is
        #only needed for unusual characters. Writing plain letters like ':' and '/'
        #that way hides the address from scanners searching for 'https://'
        if len(escapedLetters(target)) >= 2:
            hiddenLink = True
            target = decodePdfEscapes(target)
        if "://" in target and linksToProgram(target) and target not in programLinks:
            programLinks.append(target)
        if "://" in target:
            host = getHost(target)
            if isIpAddress(host) and not isLocalIp(host) and host not in ipLinks:
                ipLinks.append(host)
    if ipLinks != []:
        reasons.append({"title": "Link to a bare IP address",
                        "detail": f"It links to a server with no name, only a number: {shortList(ipLinks)}. Real companies link to their website's name.",
                        "points": 30})
    if programLinks != []:
        reasons.append({"title": "Link downloads a program",
                        "detail": f"A link in it downloads a program: {shortList([defangUrl(u) for u in programLinks])}. Documents that tell you to download and run something are a common way malware spreads.",
                        "points": 40})
    if hiddenLink:
        reasons.append({"title": "Link address is hidden",
                        "detail": "A link's address is written in codes ('\\072' for ':') instead of letters, so scanners searching for web addresses miss it. Real PDF makers don't do this.",
                        "points": 35})
    return reasons

#Return the '\ddd' codes in a PDF string that stand for plain, printable letters
#(only those: codes for accented letters like 'é' are normal).
#Ex: 'https\072\057\057a.com' gives ['072', '057', '057']
def escapedLetters(s):
    return [code for code in re.findall(r"\\([0-7]{3})", s) if 0x20 <= int(code, 8) <= 0x7e]

#Return s with every '\ddd' code turned back into its letter.
#Ex: 'https\072\057\057a.com' gives 'https://a.com'
def decodePdfEscapes(s):
    return re.sub(r"\\([0-7]{3})", octalToLetter, s)

def octalToLetter(match):
    return chr(int(match.group(1), 8))

#Show a web address so it can't be clicked: 'https://evil.com' gives 'hxxps://evil[.]com'
def defangUrl(url):
    return url.replace("http", "hxxp").replace(".", "[.]")

#Search the file's readable text for signs that it talks to a server or sets itself
#up to run on startup. Returns a list of reasons (could be empty).
def checkSuspiciousStrings(filename, data):
    #compressed files are scrambled, so any "text" in them is just random bytes
    #that happen to be readable
    realType = detectRealType(data)
    if realType == "pdf":
        #PDFs are in COMPRESSED_TYPES because their pages are usually compressed,
        #but their commands (like /JavaScript or /Launch) are always plain text,
        #so search those with the rules. Skip the web address and IP checks:
        #links in a PDF are normal
        strings = [decodePdfNames(s) for s in extractStrings(data)]
        return checkRules(strings, False, True) + checkPdfLure(data)
    if realType in COMPRESSED_TYPES:
        return []

    program = isProgram(filename, data)      # some signs only matter if the file can run
    urls = []                                # every web address found
    ips = []                                 # outside IPs used in a web address
    bareIps = []                             # outside IPs written on their own
    downloads = []                           # programs downloaded from an IP address
    #a set remembers what's already listed; checking a set is instant, while
    #checking a long list gets slow in a big file with thousands of addresses
    seen = set()
    #look through both normal text and Windows "wide" text, in the whole file
    wideStrings = extractWideStrings(data)
    strings = extractStrings(data) + wideStrings
    versions = versionNumbers(wideStrings)
    for s in strings:
        for url in findUrls(s):              # every web address in this piece of text
            if url in seen:                  # already handled this address, skip it
                continue
            seen.add(url)
            #web addresses only count in programs (see below), so only programs need
            #the slower certificate check; skipping it keeps huge web pages fast.
            #Signature addresses are part of a program's signature, not a warning sign
            #the server's address, Ex: 'http://45.33.12.7:80/a.exe' gives '45.33.12.7'
            #(getHost also sees through the 'fake-name@real-server' trick)
            host = getHost(url)
            #an address on your own computer or network (like a test server at
            #'http://127.0.0.1:8000/') never reaches the internet, so skip it
            if isLocalHost(host):
                continue
            if program and not isCertificateUrl(url):
                urls.append(url)
            #a program that downloads another program straight from an IP address
            #(Ex: 'http://45.33.12.7/update.exe') is how most malware fetches the next stage
            if program and isIpAddress(host) and linksToProgram(url) and url not in downloads:
                downloads.append(url)
            if isIpAddress(host) and host not in PUBLIC_DNS_SERVERS and host not in seen:
                seen.add(host)
                ips.append(host)
        #a bare IP (no 'http://') is only counted in programs, since normal
        #documents can mention IP addresses (like network setup guides)
        if program:
            for ip in findIps(s):
                if (not isLocalIp(ip) and ip not in PUBLIC_DNS_SERVERS and ip not in seen
                        and ip not in versions):
                    seen.add(ip)
                    bareIps.append(ip)

    reasons = []
    if downloads != []:
        reasons.append({"title": "Downloads a program from a bare IP",
                        "detail": f"It contains links to programs on servers with no name, only a number: {shortList(downloads)}. Malware uses this to fetch more malware.",
                        "points": 40})
    #normal programs rarely connect straight to a number instead of a name like
    #google.com, since numbers change and are hard to trace back to an owner.
    #An IP inside a web address ('http://45.33.12.7/a.exe') is clearly a server
    #to download from, so it's worth more
    if ips != []:
        reasons.append({"title": "Calls a shady server",
                        "detail": f"It contains web addresses that go straight to an IP address: {shortList(ips)}.",
                        "points": 20})
    #a bare IP on its own could be a server, but big normal programs (like
    #browsers) also hold settings and lists with IPs in them, so it's a smaller warning
    if bareIps != []:
        reasons.append({"title": "Contains IP addresses",
                        "detail": f"It contains raw IP addresses it might connect to: {shortList(bareIps)}.",
                        "points": 10})
    #web addresses are normal in documents and web pages, so only count them in programs.
    #0 points: almost every program has some (help pages, update checks), malware or
    #not, so it's shown as information but doesn't change the score
    if urls != [] and program:
        reasons.append({"title": "Connects to the internet",
                        "detail": f"This program contains web addresses: {shortList(urls)}.",
                        "points": 0})
    #every word group in rules.txt (like the startup words), found in one pass
    #with Aho-Corasick
    reasons.extend(checkRules(strings, program))
    #the saved passwords of many different apps (an info-stealer)
    reasons.extend(checkStealerTargets(strings, program))
    return reasons

#AI Citation: Claude Code wrote Check 8
################################################################################
# Check 8: the EICAR test file
################################################################################
#The EICAR test string: a harmless 68-character "fake virus" that every antivirus
#agrees to flag, so scanners can be tested without real malware.
#It's split in two so this .py file itself doesn't look like the EICAR file to
#your computer's antivirus (it only checks the whole string in one piece).
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"           # first half ('\\' is one backslash)
         + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")  # second half

#The official rule says a real EICAR file is at most 128 bytes, starts with the
#string, and has only whitespace after it (space, tab, newlines, or Ctrl-Z).
EICAR_MAX_SIZE = 128
EICAR_ALLOWED_AFTER = b" \t\r\n\x1a"

#Return a reason if the file is the EICAR test file, or None if it isn't.
def checkEicar(data):
    if len(data) > EICAR_MAX_SIZE:           # too big to be the EICAR file
        return None
    if not data.startswith(EICAR):           # doesn't begin with the test string
        return None
    rest = data[len(EICAR):]                 # whatever comes after the string
    for byte in rest:                        # every leftover byte...
        if byte not in EICAR_ALLOWED_AFTER:  # ...must be whitespace
            return None
    return {"title": "Known test virus (EICAR)",
            "detail": "This is the EICAR test file. It's harmless, but every antivirus treats it as a virus on purpose.",
            "points": 100}

#The EICAR file sets off two checks (the EICAR check and the known-file list),
#which say the same thing. For the page, merge them into one friendly reason,
#with the fingerprint as evidence, and mark the results as a test file so the
#page shows "Test file detected" instead of a scary red verdict.
#Returns the results unchanged if the file isn't the EICAR file.
EICAR_TITLES = {"Known test virus (EICAR)", "Known malware", "Known malware (MalwareBazaar)"}

def mergeEicar(results, data):
    titles = [reason["title"] for reason in results["reasons"]]
    if "Known test virus (EICAR)" not in titles:
        return results
    fingerprint = sha256Of(data)
    if fingerprint in KNOWN_HASHES:
        matchedOn = "Cheztrap's known-file list"
    else:
        matchedOn = "The EICAR test pattern"
    merged = {"title": "It's the EICAR test file",
              "detail": "A tiny, harmless file that security teams use to check antivirus is working. "
                        "Every antivirus treats it as a virus on purpose.",
              "points": 100,
              "evidence": {"fingerprint": fingerprint, "matchedOn": matchedOn}}
    others = [reason for reason in results["reasons"] if reason["title"] not in EICAR_TITLES]
    return dict(results, reasons=[merged] + others, test=True)

#A short summary of the file for the "Your file" card: the badge on the file
#icon, and a chip saying what the file really is.
#Ex: a Mac program named photo.jpg gives badge '.jpg?' and the warning chip
#'Says .jpg · really a Mac program'.
def describeFile(filename, data):
    exts = getExtensions(filename)
    ext = exts[-1] if exts != [] else ""
    realType = detectRealType(data)
    if realType in PROGRAM_NAMES:
        kindName = PROGRAM_NAMES[realType]
    elif realType is not None:
        kindName = realType.upper() + " file"
    else:
        kindName = None
    lying = checkMagicBytes(filename, data) is not None   # the name doesn't match the bytes

    if ext == "":
        badge = "file"
    else:
        badge = "." + ext + ("?" if lying else "")
    if len(badge) > 6:                       # keep the badge small on the icon
        badge = badge[:5] + "…"

    if lying and kindName is None:           # contents Cheztrap doesn't recognize
        chip, warn = f"Says .{ext} · contents not recognized", True
    elif lying:
        chip, warn = f"Says .{ext} · really a {kindName}", True
    elif isProgram(filename, data):
        chip, warn = (f".{ext} · program" if ext else "Program"), True
    elif ext:                                # honest name: the extension says it all
        chip, warn = f".{ext} file", False
    else:
        chip, warn = None, False
    return {"badge": badge, "chip": chip, "warn": warn}

#AI Citation: Claude Code wrote Check 9
################################################################################
# Check 9: Office macros
################################################################################
#
#A macro is a small program (written in VBA) saved inside a Word, Excel or
#PowerPoint file. They're the most common way documents carry malware: the file
#says "Click Enable Content to see this invoice", and the macro downloads the real
#malware. Macros live in two places:
#  - new Office files (.docm, .xlsm...) are zips with a 'vbaProject.bin' inside
#  - old Office files (.doc, .xls...) are OLE files with a '_VBA_PROJECT' part
#
#The macro code itself is squished with Microsoft's own compression (MS-OVBA), so
#words like 'Document_Open' can't be found by a plain search. decompressVba
#unsquishes it so the rules can read it.

#The name of the macro part inside an OLE file, stored as wide (UTF-16) text.
#Excel calls it '_VBA_PROJECT_CUR', which starts the same, so this finds both.
VBA_PROJECT_MARKER = "_VBA_PROJECT".encode("utf-16-le")

#Every squished macro starts with the line 'Attribute VB_Name = ...'. Squished,
#that's a flag byte of 0 (meaning "the next 8 letters are plain") then 'Attribut',
#so this marks where each macro's code begins (3 bytes after the real start).
VBA_CODE_MARKER = b"\x00Attribut"

MAX_MACRO_SIZE = 5 * 1024 * 1024             # stop unsquishing past 5 MB (bomb protection)

#Unsquish MS-OVBA compressed data that starts at data[start]. Returns the
#unsquished bytes (possibly cut short if the data is broken).
#
#How it works: the data is split into chunks of up to 4096 letters. Inside a
#chunk, a "flag byte" comes before every 8 pieces, and each of its 8 bits says
#what the next piece is:
#  bit 0 = a plain letter: copy it as-is
#  bit 1 = a 2-byte "copy token": go back 'offset' letters in what we've unsquished
#          so far and copy 'length' letters from there (repeats are stored once)
#The token splits its 16 bits between offset and length, and the split moves as
#the chunk grows (further back needs more bits), which is what bitCount works out.
#Ex: 'abcabcabc' is stored as 'abc' + one token meaning "go back 3, copy 6"
def decompressVba(data, start):
    if start < 0 or data[start:start + 1] != b"\x01":    # every one starts with byte 1
        return b""
    out = bytearray()
    pos = start + 1
    while pos + 2 <= len(data) and len(out) < MAX_MACRO_SIZE:
        header = readInt(data, pos, 2)
        if (header >> 12) & 0b111 != 0b011:  # every chunk header has 011 here; if
            break                            # not, we've reached the end of the macro
        chunkEnd = min(pos + (header & 0xFFF) + 3, len(data))   # where this chunk ends
        isSquished = header >> 15 == 1       # the top bit: is this chunk compressed?
        pos += 2
        chunkStart = len(out)                # copy tokens only reach back to here

        if not isSquished:                   # a plain chunk: always 4096 letters
            out += data[pos:pos + 4096]
            pos += 4096
            continue

        while pos < chunkEnd:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunkEnd:
                    break
                if flags & (1 << bit) == 0:  # a plain letter
                    out.append(data[pos])
                    pos += 1
                else:                        # a copy token
                    if pos + 2 > chunkEnd:
                        return bytes(out)    # broken: the token is cut off
                    token = readInt(data, pos, 2)
                    pos += 2
                    #bits needed to reach back to the chunk's start (at least 4)
                    bitCount = max((len(out) - chunkStart - 1).bit_length(), 4)
                    offset = (token >> (16 - bitCount)) + 1
                    length = (token & (0xFFFF >> bitCount)) + 3
                    if offset > len(out) - chunkStart:
                        return bytes(out)    # broken: points before the chunk
                    #copy one letter at a time, since the copy can overlap what
                    #it's writing (Ex: "go back 1, copy 5" repeats one letter 5 times)
                    for i in range(length):
                        out.append(out[-offset])
        pos = chunkEnd
    return bytes(out)

#Find every squished macro in the data, unsquish each one, and return all of
#their code as one string.
#(This searches the raw bytes for VBA_CODE_MARKER instead of fully reading the
#OLE file's folder structure. That works when each macro is stored in one piece,
#which is what Office does for normal-sized macros.)
def extractMacroCode(data):
    code = []
    pos = data.find(VBA_CODE_MARKER)
    while pos != -1 and len(code) < 100:
        module = decompressVba(data, pos - 3)
        if module != b"":
            code.append(module.decode("latin-1"))   # latin-1 turns every byte into a letter
        pos = data.find(VBA_CODE_MARKER, pos + 1)
    return "\n".join(code)

#Macro names that Office runs by itself, with no click: when the file is opened,
#closed, or when a new one is made from it. A macro with one of these names runs
#as soon as the person clicks "Enable Content".
AUTO_RUN_MACROS = ["autoopen", "auto_open", "autoexec", "autoclose", "auto_close",
                   "autonew", "document_open", "document_close", "document_new",
                   "documentopen", "workbook_open", "workbook_activate",
                   "workbook_close", "workbook_beforeclose"]
AUTO_RUN_MATCHER = buildMatcher(AUTO_RUN_MACROS)      # Aho-Corasick, like the rules

#Return the macro data for this file: the whole file if it's an OLE file with a
#macro part, the vbaProject.bin inside it if it's a zip-based Office file, or
#None if it has no macros.
def getMacroData(data):
    realType = detectRealType(data)
    if realType == "ole":
        if VBA_PROJECT_MARKER in data:
            return data
        return None
    if realType != "zip":
        return None
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        for info in zf.infolist():
            if baseName(info.filename).lower() == "vbaproject.bin":
                if info.file_size > MAX_INNER_FILE_SIZE:   # too big to unzip safely
                    return None
                with zf.open(info) as f:
                    return f.read(MAX_INNER_FILE_SIZE)
    except Exception:                        # broken zip: checkZipContents reports that
        return None
    return None

#Check if the file contains Office macros, if any of them run by themselves, and
#what their code does (using the "macros" groups in rules.txt).
#Returns a list of reasons (could be empty).
def checkMacros(filename, data, depth=0):
    #a vbaProject.bin inside a zip was already checked as part of that zip
    #(checkInnerFiles skips it), so it's never reported twice
    if depth > 0 and baseName(filename).lower() == "vbaproject.bin":
        return []
    macroData = getMacroData(data)
    if macroData is None:
        return []

    reasons = [{"title": "Contains macros",
                "detail": "It has macros: small programs that run inside Word, Excel or PowerPoint. Most documents don't need them, so be careful clicking \"Enable Content\".",
                "points": 25}]

    code = extractMacroCode(macroData).lower()
    autoRun = findMatches(AUTO_RUN_MATCHER, code)
    if autoRun != []:
        reasons.append({"title": "Macro runs by itself",
                        "detail": f"A macro is set to run automatically when the file is opened or closed: {shortList(autoRun)}.",
                        "points": 30})
    #what the macro code does: download files, start other programs...
    reasons.extend(checkRules(code.split("\n"), False, isMacro=True))
    return reasons


#AI Citation: Claude Code wrote Check 10
################################################################################
# Check 10: RTF documents with embedded objects
################################################################################
#
#RTF is an old text-based document format that Word still opens. An RTF can carry
#"objects" (other files or programs stored inside it as long runs of hex digits),
#and that's how the most common Word exploits are delivered: an object for the old
#Equation Editor (CVE-2017-11882), or one that loads a file from the internet
#(CVE-2017-0199). Since the object is stored as hex, its name 'Equation.3' shows
#up as '4571756174696f6e2e33', so both forms are searched for.
#
#Attackers break up the hex with spaces, newlines and RTF commands (like '\par')
#to hide it, so those are removed before searching the hex.

#Return the hex digits of a piece of text, written in lowercase. Ex: 'OLE2Link' gives
#'4f4c45324c696e6b'
def toHex(text):
    return text.encode("latin-1").hex()

#(title, points, detail, [what to look for in the plain RTF], [what to look for in the hex])
RTF_OBJECT_SIGNS = [
    ("Equation Editor exploit", 60,
     "It holds an object for Microsoft's old Equation Editor, which has a famous security hole (CVE-2017-11882) that lets a document run code just by being opened",
     ["equation.3"],
     [toHex("Equation.3"),
      "Equation Native".encode("utf-16-le").hex(),   # its part's name, in wide text
      "02ce020000000000c000000000000046"]),   # the Equation Editor's ID number (CLSID)
    ("Loads code from the internet", 50,
     "It holds a link object (OLE2Link) that downloads and runs a file from the internet when the document opens (CVE-2017-0199)",
     [],
     [toHex("OLE2Link")]),
    ("Carries a hidden file", 40,
     "It holds a 'Package' object: a whole file (often a program or script) packed inside the document, waiting to be opened",
     ["\\objclass package"],
     [toHex("Package") + "00"]),
]

#Return True if the data is an RTF document. Word only needs '{\rt' at the start
#(not the full '{\rtf1'), which attackers use to dodge scanners.
def isRtf(data):
    return data.lstrip()[:4] == b"{\\rt"

#Return a list of reasons for an RTF's embedded objects (could be empty).
def checkRtf(data):
    if not isRtf(data):
        return []
    text = data.decode("latin-1").lower()
    hasObject = "\\object" in text or "\\objdata" in text
    if not hasObject:
        return []
    #remove RTF commands ('\par', '\bin0'...) and anything that isn't a hex digit
    hexText = re.sub(r"[^0-9a-f]", "", re.sub(r"\\[a-z]+-?[0-9]* ?", "", text))

    reasons = [{"title": "Document with an embedded object",
                "detail": "This RTF document has another file or program stored inside it. That's how most Word exploits get in.",
                "points": 25}]
    if "\\objupdate" in text:
        reasons.append({"title": "Object updates itself on open",
                        "detail": "An embedded object is set to update automatically, so it runs as soon as the document opens, with no click needed.",
                        "points": 30})
    for title, points, detail, plain, hexWords in RTF_OBJECT_SIGNS:
        if any(w in text for w in plain) or any(h in hexText for h in hexWords):
            reasons.append({"title": title, "detail": detail + ".", "points": points})
    return reasons


#AI Citation: Claude Code wrote Check 12
################################################################################
# Check 12: scrambled (obfuscated) JavaScript
################################################################################
#Tools like "javascript-obfuscator" rename everything to names like '_0x3f2a1b'
#and hide every string, so nobody can read what the code does. Normal websites
#"minify" their code too (short names like 'a' and 'b'), but that doesn't make
#_0x names, so lots of them is a strong sign someone is hiding the code.
SCRIPT_EXTS = {"js", "mjs", "cjs", "jse", "ts"}
OBFUSCATED_NAME = rb"_0x[0-9a-f]{4,6}"
MIN_OBFUSCATED_NAMES = 100                   # times an _0x name appears
MAX_SCRIPT_SCAN = 5 * 1024 * 1024

def checkObfuscatedScript(filename, data):
    exts = getExtensions(filename)
    if exts == [] or exts[-1] not in SCRIPT_EXTS:
        return []
    count = len(re.findall(OBFUSCATED_NAME, data[:MAX_SCRIPT_SCAN]))
    if count < MIN_OBFUSCATED_NAMES:
        return []
    return [{"title": "Scrambled script",
             "detail": f"The code is run through an obfuscator ({count} made-up names like '_0x3f2a1b'), so nobody can read what it does. Normal code is shortened, not scrambled like this.",
             "points": 30}]


#AI Citation: Claude Code wrote Check 14
################################################################################
# Check 14: phishing web pages (fake login pages saved as a file)
################################################################################
#
#Scammers email a fake login page as a file. It opens from the person's own
#computer, so there's no web address to look suspicious, and whatever they type is
#sent to the scammer. This check only READS the page: it never runs it, opens it in
#a browser, or loads anything from the internet. The steps are:
#  1. readPage: a small tag reader collects the forms, boxes, scripts and redirects
#  2. readScript: simple searches find what each script does
#  3. text that a script hides (like base64) is decoded and goes back to step 1
#  4. checkWebPage turns everything that was found into reasons
WEB_PAGE_EXTS = {"html", "htm", "xhtml", "shtml", "svg"}

#Limits, so a huge or nested page can't freeze the app. (scanPart also limits the
#page itself to its first 3 MB and last 1 MB.)
MAX_PAGE_LAYERS = 3                          # hidden page inside a hidden page...
MAX_PAGE_DECODED = 2 * 1024 * 1024           # total characters decoded per file
MAX_PAGE_JOINED = 16 * 1024 * 1024           # total characters joined with + per file
MAX_PAGE_TAGS = 400000                       # most tags read per file
MAX_PAGE_ATTRIBUTES = 400000                 # most attributes (like href="...") per file
MAX_PAGE_SECONDS = 1.25                      # a backup: stop reading after this much work
MAX_CUT_OFF = 200                            # letters lost to a tag that never ends
MAX_STYLE_SCAN = 100000                      # most letters of <style> looked at
MAX_CODE_NESTING = 5                         # atob(unescape(atob(...)))
MAX_CODE_SPOTS = 20000                       # most places looked at per kind of search

FEW_LETTERS = 200                            # a page with less text than this is "almost empty"
MIN_HIDDEN_BLOCK = 200                       # decoded text this long counts as "large"
MIN_PLAIN_BLOCK = 2000                       # same, for plain text given to document.write
NEAR_TEXT = 600                              # letters around a password box that are "next to" it
NEAR_CODE = 3000                             # letters of code that count as "close together"
MAX_REFRESH_SECONDS = 5                      # a redirect this fast counts as instant

#Brands scammers copy: (name, words that mean it, its own sign-in websites).
#Sites where anyone can put up a page (like sharepoint.com or script.google.com) are
#left out on purpose, since scammers use those to collect passwords.
PAGE_BRANDS = [
    ("Microsoft", ["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint"],
     ["microsoft.com", "microsoftonline.com", "login.live.com"]),
    ("Google", ["google", "gmail"], ["accounts.google.com"]),
    ("PayPal", ["paypal"], ["paypal.com"]),
    ("DocuSign", ["docusign"], ["account.docusign.com", "www.docusign.net"]),
    ("Apple", ["apple id", "apple account", "icloud"], ["apple.com", "icloud.com"]),
    ("Amazon", ["amazon"], ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de"]),
    ("Facebook", ["facebook"], ["facebook.com"]),
    ("Instagram", ["instagram"], ["instagram.com"]),
    ("LinkedIn", ["linkedin"], ["linkedin.com"]),
    ("Netflix", ["netflix"], ["netflix.com"]),
    ("Dropbox", ["dropbox"], ["www.dropbox.com"]),
    ("Adobe", ["adobe"], ["adobe.com", "adobelogin.com"]),
    ("DHL", ["dhl"], ["dhl.com"]),
    ("Chase", ["chase bank", "chase online", "jpmorgan"], ["chase.com"]),
    ("Bank of America", ["bank of america"], ["bankofamerica.com"]),
    ("Wells Fargo", ["wells fargo"], ["wellsfargo.com"]),
    ("Citibank", ["citibank"], ["citi.com", "citibank.com"]),
    ("HSBC", ["hsbc"], ["hsbc.com", "hsbc.co.uk"]),
]
#Phrases that name a brand on ordinary login pages, so they don't count. ("Sign in
#with your Microsoft account" still does: only the word right after 'with' is removed.)
BRAND_MENTIONS = (r"(?:sign ?in|log ?in|sign ?up|continue) (?:with|using) \w+"
                  r"|google (?:play|privacy policy|terms)")

#Return the outside server an address goes to, or None if it stays in the page's own
#folder or on this computer. Browsers forgive sloppy addresses, so this does too.
#Ex: 'https://a.example/x', '//a.example/x' and 'https:\\a.example' give 'a.example',
#while 'login.php' gives None
def outsideHost(address):
    address = re.sub(r"[\x00-\x20]", "", address[:2000])      # browsers skip these
    match = re.match(r"(?:https?:[/\\]*|[/\\]{2})([^/\\].*)", address, re.IGNORECASE)
    if match is None:
        return None
    host = getHost("http://" + match.group(1).replace("\\", "/"))
    if not isRealHost(host) or isLocalHost(host):
        return None
    return host

#Add an item to a list if it isn't there yet (and isn't None).
def addOnce(items, item):
    if item is not None and item not in items:
        items.append(item)

#Everything found in the page and in the pages hidden inside it.
def newPageFindings():
    return {"tags": 0,                       # tags read so far
            "attributes": 0,                 # and their attributes, like href="..."
            "decodeLeft": MAX_PAGE_DECODED,  # how much more may be decoded
            "joinLeft": MAX_PAGE_JOINED,     # how much more may be joined with +
            "stopAt": time.thread_time() + MAX_PAGE_SECONDS,
            "cutShort": False,               # True once some part couldn't be read
            "hasPassword": False,
            "secrets": [],                   # other private things it asks for (see SECRET_BOXES)
            "formHosts": [],                 # outside servers that get a password from a form
            "secretHosts": [],               # outside servers that get those other things
            "codeHosts": [],                 # outside servers that code sends typed text to
            "redirectHosts": [],
            "frameHosts": [],                # outside sites shown in a full-screen <iframe>
            "letters": 0,                    # how much text the page shows
            "brandText": [],                 # the words next to each password box
            "telegram": False,
            "hiddenBlock": False,            # a large block of hidden page or code
            "numberPage": False,             # a page built from a long list of numbers
            "buildsFile": False,             # builds a file and downloads it by itself...
            "storedFile": False,             # ...and the file's contents are in the page
            "selfClick": False,              # some script clicks something
            "downloadLink": False,           # a download link with the file inside it
            "svgScript": False}

#Return True if this file has used up its time. (thread_time counts only the work this
#scan does, so a busy server doesn't make a normal page look too slow to read.)
def outOfTime(found):
    if time.thread_time() > found["stopAt"]:
        found["cutShort"] = True
        return True
    return False

################################################################################
# Check 14 (continued): reading a page's tags
################################################################################
#Python's own html.parser isn't used, because some versions get extremely slow on
#broken pages: 160 KB of '<!--' takes Python 3.12 about 19 seconds, since it searches
#for the missing '-->' again from every '<!--'. The reader below only ever moves
#forward. When an ending is missing it searches for it once and then stops, which is
#also what browsers do: they ignore everything after a tag that never ends.
SPACE = r"[ \t\n\r\f]"
TAG_START = re.compile(r"<(?=[A-Za-z/!?])")  # any other '<' is just text, like 'a < b'
TAG_NAME = re.compile(r"[^ \t\n\r\f/>]+")
ATTRIBUTE_GAP = re.compile(r"[ \t\n\r\f/]*")
ATTRIBUTE_NAME = re.compile(r"=?[^ \t\n\r\f/>=]*")
ATTRIBUTE_EQUALS = re.compile(SPACE + "*=" + SPACE + "*")
PLAIN_VALUE = re.compile(r"[^ \t\n\r\f>]*")  # a value with no quotes around it
COMMENT_END = re.compile(r"--!?>")
#Tags whose insides are plain text, so a '<' in there doesn't start a tag
RAW_TAGS = {tag: re.compile(rf"</{tag}(?=[ \t\n\r\f/>])", re.IGNORECASE)
            for tag in ("script", "style", "title", "textarea", "xmp", "iframe")}

#Turn HTML codes back into letters. Ex: '&#104;i &amp; bye' gives 'hi & bye'
#Zeros at the front and huge numbers are taken out first, since Python is slow (or
#crashes) turning a number with thousands of digits into an integer.
def decodeHtmlCodes(s):
    if "&" not in s:
        return s
    s = re.sub(r"&#([xX]?)0+(?=[0-9a-fA-F])", r"&#\1", s)
    s = re.sub(r"&#(?:[0-9]{8,}|[xX][0-9a-fA-F]{8,});?", "\ufffd", s)
    return html.unescape(s)

#Read a tag's attributes, starting at text[pos]. Returns (attributes, True if it ends
#in '/>', where the tag ends), or None if the tag never ends.
#Ex: ' type="text" name=q>' gives ({"type": "text", "name": "q"}, False, 20)
def readAttributes(text, pos, found):
    info = {}
    while True:
        gap = ATTRIBUTE_GAP.match(text, pos)
        pos = gap.end()
        if pos >= len(text):
            return None
        if text[pos] == ">":
            return info, gap.group().endswith("/"), pos + 1
        found["attributes"] += 1
        if found["attributes"] > MAX_PAGE_ATTRIBUTES:
            return None
        if found["attributes"] % 1000 == 0 and outOfTime(found):
            return None
        name = ATTRIBUTE_NAME.match(text, pos)
        pos = name.end()
        value = ""
        equals = ATTRIBUTE_EQUALS.match(text, pos)
        if equals is not None:
            pos = equals.end()
            quote = text[pos:pos + 1]
            if quote == "\"" or quote == "'":
                end = text.find(quote, pos + 1)
                if end == -1:
                    return None
                value = text[pos + 1:end]
                pos = end + 1
            else:
                plain = PLAIN_VALUE.match(text, pos)
                value = plain.group()
                pos = plain.end()
        #browsers use the FIRST of a repeated attribute
        info.setdefault(name.group().lower(), decodeHtmlCodes(value))

#Return where a comment (or anything else starting with '<!', '<?' or '</') ends, or -1
#if it never does.
def endOfMarkup(text, pos):
    if text.startswith("<!--", pos):
        end = COMMENT_END.search(text, pos + 2)
        return -1 if end is None else end.end()
    end = text.find(">", pos)
    return -1 if end == -1 else end + 1

#Go through the page once, giving each tag and piece of text to the reader.
def readTags(text, reader, found):
    pos = 0
    while True:
        start = TAG_START.search(text, pos)
        if start is None:                    # no more tags: the rest is text
            reader.readText(text[pos:])
            return
        if start.start() > pos:
            reader.readText(text[pos:start.start()])
        pos = start.start()
        name = TAG_NAME.match(text, pos + 1)

        if not text[pos + 1].isalpha():      # '</a>', '<!-- -->', '<!doctype>' or '<?xml?>'
            #in an .svg, '<![CDATA[...]]>' holds plain text
            isCdata = reader.svgDepth > 0 and text.startswith("<![CDATA[", pos)
            if isCdata:
                end = text.find("]]>", pos)
                if end != -1:
                    reader.readText(text[pos + 9:end])
                    end += 3
            else:
                end = endOfMarkup(text, pos)
            if end == -1:
                break
            if text[pos + 1] == "/":
                reader.readEndTag(TAG_NAME.match(text, pos + 2))
            pos = end
            continue

        found["tags"] += 1
        if found["tags"] > MAX_PAGE_TAGS:
            found["cutShort"] = True
            return
        if found["tags"] % 1000 == 0 and outOfTime(found):
            return
        tag = name.group().lower().split(":")[-1]      # 'svg:script' is a script too
        if text[name.end():name.end() + 1] == ">":     # no attributes: the usual case
            info, selfClosing, end = {}, False, name.end() + 1
        else:
            result = readAttributes(text, name.end(), found)
            if result is None:
                break
            info, selfClosing, end = result
        pos = end
        reader.readStartTag(tag, info, selfClosing)
        #'<script/>' has no insides in an .svg, but in a normal page the '/' is ignored
        if tag in RAW_TAGS and not (selfClosing and reader.svgDepth > 0):
            close = RAW_TAGS[tag].search(text, pos)
            end = len(text) if close is None else close.start()
            reader.readInsides(tag, info, text[pos:end])
            pos = end

    #a tag or comment never ended. A few cut-off letters are just a bad download, but
    #more than that could be a page made to stop scanners from reading it
    if len(text) - pos > MAX_CUT_OFF or found["attributes"] > MAX_PAGE_ATTRIBUTES:
        found["cutShort"] = True

################################################################################
# Check 14 (continued): what each tag means
################################################################################
#Kinds of boxes that never hold a password or a card number.
OTHER_BOXES = {"hidden", "checkbox", "radio", "submit", "button", "image", "file", "reset",
               "range", "color", "date", "month", "week", "time", "datetime-local", "search",
               "email", "url"}
#Words in a box's name or label that mean it's for a password. (An Indian 'PIN code' is
#a postal code, so that one is left out.)
PASSWORD_BOX = re.compile(r"password|passcode|\b(?:passwd|pwd|pin)\b(?! ?code)")
#Other private things scammers ask for: (what it is, words that mean it)
SECRET_BOXES = [
    ("card number", re.compile(r"(?<!library )(?<!gift )(?<!loyalty )(?<!member )(?<!membership )"
                               r"(?<!student )\b(?:card ?(?:number|num|no)|cc ?(?:number|num|no)"
                               r"|(?:credit|debit) ?card)\b")),
    ("card security code", re.compile(r"\b(?:cvv2?|cvc2?|cc csc|card (?:security|verification) code)\b")),
    ("Social Security number", re.compile(r"\b(?:ssn|social security)\b")),
    ("one-time code", re.compile(r"\b(?:otp|one ?time ?(?:code|pass ?word|pass ?code|pin)|sms code|2fa(?: code)?"
                                 r"|auth(?:entication|enticator) code)\b")),
]
#Websites whose videos and maps people really do show full-screen: (site, start of the path)
NORMAL_EMBEDS = [("youtube.com", "/"), ("youtube-nocookie.com", "/"), ("player.vimeo.com", "/"),
                 ("drive.google.com", "/file/"), ("www.google.com", "/maps"),
                 ("maps.google.com", "/"), ("openstreetmap.org", "/export/")]
FULL_HEIGHT = re.compile(r"height:100(?:%|vh)")

#Return the words that say what a box is for, in lowercase with single spaces.
#Ex: name="cardNumber" placeholder="Card no." gives 'card number card no '
def boxWords(info):
    words = []
    for name in ("name", "id", "placeholder", "aria-label", "autocomplete"):
        words.append(info.get(name, "")[:200])
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", " , ".join(words))
    #(the ',' keeps two labels from running together into a phrase nobody wrote)
    return re.sub(r"[^a-z0-9,]+", " ", text.lower())

#Return what private thing a box asks for: "password", a name from SECRET_BOXES, or
#None for an ordinary box.
def privateBox(info):
    kind = info.get("type", "").strip().lower()
    if kind == "password":
        return "password"
    if kind in OTHER_BOXES:
        return None
    words = boxWords(info)
    for secret, pattern in SECRET_BOXES:
        if pattern.search(words):
            return secret
    #'text-security' makes a normal box show dots, like a password box does
    style = info.get("style", "").lower().replace(" ", "")
    if PASSWORD_BOX.search(words) or re.search(r"text-security:(?!none)", style):
        return "password"
    return None

#Return True if the address is a video or map from a site people normally embed.
def isNormalEmbed(address):
    host = outsideHost(address)
    path = address.split("://", 1)[-1].lstrip("/").partition("/")[2]
    return any(belongsTo(host, [site]) and ("/" + path).startswith(start)
               for site, start in NORMAL_EMBEDS)

#Collects what matters from one page. readTags calls readStartTag, readEndTag,
#readText and readInsides for each piece of the page, in order.
class PageReader:
    def __init__(self, found, isSvg=False):
        self.found = found
        self.svgDepth = 1 if isSvg else 0    # how many <svg> pictures we're inside
        self.base = ""                       # <base href>: where relative addresses go
        self.forms = []                      # {"id", "addresses", "asks"}
        self.form = None                     # the form we're inside, or None
        self.boxForms = []                   # (form id, what it asks) for boxes that name a form
        self.text = []                       # the page's visible words
        self.textSize = 0
        self.boxSpots = []                   # where in the text each private box is
        self.title = ""
        self.styles = []                     # what's in the <style> tags
        self.frames = []                     # (address, its attributes) of each <iframe>
        self.scripts = []
        self.handlers = []                   # code in attributes, like onclick="..."
        self.pages = []                      # whole pages stored in an attribute

    def addText(self, text):
        self.text.append(text + " ")
        self.textSize += len(text) + 1

    def readText(self, text):
        text = decodeHtmlCodes(text).strip()
        if text != "":
            self.found["letters"] += len(text)
            self.addText(text)

    def readStartTag(self, tag, info, selfClosing):
        if tag == "svg" and not selfClosing:
            self.svgDepth += 1
        elif tag == "form" and self.form is None:      # a form inside a form is ignored
            self.form = {"id": info.get("id"), "addresses": [info.get("action", "")], "asks": []}
            self.forms.append(self.form)
        if info == {}:                       # everything below needs an attribute
            if tag in ("input", "textarea"):
                self.readBox(tag, info)
            return

        for name, value in info.items():
            if name.startswith("on"):
                self.handlers.append(value)
            elif name in ("href", "src", "action", "xlink:href", "data"):
                start = value[:40].strip().lower()
                if start.startswith("javascript:"):
                    self.handlers.append(urllib.parse.unquote(value.strip()[11:]))
                elif start.startswith("data:text/html") or start.startswith("data:image/svg"):
                    if tag != "img":         # scripts in an <img> never run
                        self.pages.append(value)

        if tag == "base" and self.base == "":
            self.base = info.get("href", "")
        elif tag in ("input", "button", "textarea"):
            self.readBox(tag, info)
        elif tag in ("iframe", "frame"):
            if info.get("srcdoc", "") != "":
                self.pages.append(info["srcdoc"])
            self.frames.append((tag, info))
        elif tag == "meta" and info.get("http-equiv", "").strip().lower() == "refresh":
            self.readRefresh(info.get("content", ""))
        elif tag == "a" and "download" in info:
            start = info.get("href", "")[:60].strip().lower()
            if start.startswith("data:") and not start.startswith("data:image/"):
                self.found["downloadLink"] = True
        if info.get("alt", "") != "":        # a logo's description, like alt="Microsoft"
            self.addText(info["alt"])
        if info.get("placeholder", "") != "":
            self.addText(info["placeholder"])

    #An <input> or <button>: does it ask for something private, and does it change where
    #the form goes?
    def readBox(self, tag, info):
        asks = privateBox(info) if tag != "button" else None
        if asks is not None:
            if asks == "password":
                self.found["hasPassword"] = True
            else:
                addOnce(self.found["secrets"], asks)
            self.boxSpots.append(self.textSize)
            if "form" in info:               # form="id" puts it in a form somewhere else
                self.boxForms.append((info["form"], asks))
            elif self.form is not None:
                addOnce(self.form["asks"], asks)
        if "formaction" in info and self.form is not None:
            self.form["addresses"].append(info["formaction"])

    #<meta http-equiv="refresh" content="0; url=https://...">
    def readRefresh(self, content):
        match = re.match(r"\s*(\d{0,6})[\d.]{0,20}\s{0,20}[;,]?\s{0,20}(?:url\s{0,20}=)?\s{0,20}['\"]?([^'\"]*)",
                         content[:2000], re.IGNORECASE)
        if match is not None and int(match.group(1) or 0) <= MAX_REFRESH_SECONDS:
            addOnce(self.found["redirectHosts"], outsideHost(match.group(2)))

    #What's between <script> and </script> (or another tag in RAW_TAGS).
    def readInsides(self, tag, info, text):
        if tag == "script":                  # (some scripts only hold JSON data, not code)
            if text.strip() != "" and "json" not in info.get("type", "").lower():
                self.scripts.append(text)
        elif tag == "style":
            self.styles.append(text)
        elif tag == "title":
            self.title += " " + decodeHtmlCodes(text[:200])
        elif tag in ("textarea", "xmp"):
            self.readText(text)

    def readEndTag(self, name):
        tag = "" if name is None else name.group().lower().split(":")[-1]
        if tag == "form":
            self.form = None
        elif tag == "svg" and self.svgDepth > 0:
            self.svgDepth -= 1

    #After the last tag: work out where private things go and what's written near them.
    def finish(self):
        for formId, asks in self.boxForms[:100]:
            for form in self.forms[:1000]:
                if form["id"] == formId:
                    addOnce(form["asks"], asks)
        for form in self.forms:
            for address in form["addresses"] if form["asks"] != [] else []:
                host = outsideHost(address)
                if host is None and not re.match(r"\s*[a-z]+:", address, re.IGNORECASE):
                    host = outsideHost(self.base)      # 'login.php' goes to <base>'s site
                if "password" in form["asks"]:
                    addOnce(self.found["formHosts"], host)
                if form["asks"] != ["password"]:
                    addOnce(self.found["secretHosts"], host)
        text = "".join(self.text)
        for spot in self.boxSpots[:20]:
            near = text[max(0, spot - NEAR_TEXT):spot + NEAR_TEXT]
            self.found["brandText"].append(self.title + " " + near)
        self.findFullScreenFrames()

    #Find outside sites shown over the whole page. (Whether the page has anything else on
    #it is checked at the end, in checkWebPage.)
    def findFullScreenFrames(self):
        styles = "".join("".join(self.styles)[:MAX_STYLE_SCAN].lower().split())
        for tag, info in self.frames[:100]:
            address = info.get("src", "")
            host = outsideHost(address)
            if host is None or isNormalEmbed(address):
                continue
            style = "".join(info.get("style", "").lower().split())
            height = info.get("height", "").strip()
            isFull = (tag == "frame" or height == "100%" or FULL_HEIGHT.search(style)
                      or re.search(r"position:(?:fixed|absolute).*(?:inset:0|bottom:0)", style[:2000])
                      #the size can be set in a <style> tag instead
                      or (height == "" and FULL_HEIGHT.search(styles)))
            if isFull:
                addOnce(self.found["frameHosts"], host)

#Read one page. Returns (its scripts, the pages stored inside its attributes).
def readPage(text, found, isSvg=False):
    reader = PageReader(found, isSvg)
    readTags(text, reader, found)
    reader.finish()
    scripts = reader.scripts
    if reader.handlers != []:
        scripts = scripts + ["\n;".join(reader.handlers)]
    return scripts, reader.pages

################################################################################
# Check 14 (continued): reading a page's scripts
################################################################################
#These patterns only find text. Repeats have limits ({0,20} instead of *) because
#a page made to be slow could otherwise keep the search busy for hours.
STRING_START = re.compile(r"[\"'`]")
CODE_NAME = re.compile(r"[A-Za-z_$][\w$]{0,60}")
#name = ... or name += ... (but not name == ...)
ASSIGNMENT = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]{0,60})\s{0,20}(\+?)=(?![=>])\s{0,20}")
PLUS_SIGN = re.compile(r"\s{0,20}\+(?![+=])\s{0,20}")
CLOSE_PAREN = re.compile(r"\s{0,20}\)")
#the functions that turn hidden text back into normal text
DECODER = re.compile(r"(?<![\w$])(atob|unescape|decodeURIComponent|decodeURI|escape|eval"
                     r"|String\.fromCharCode)\s{0,20}\(\s{0,20}")
#code that puts text into the page or runs it
PAGE_WRITER = re.compile(r"(?:document\.write(?:ln)?\s{0,20}\(|(?:inner|outer)HTML\s{0,20}\+?=(?!=)"
                         r"|(?<![\w$])eval\s{0,20}\()\s{0,20}")
#code that sends something: fetch(address), x.open("POST", address), $.post(address)...
SENDER = re.compile(r"(?:(?<![\w$])fetch\s{0,20}\(|sendBeacon\s{0,20}\("
                    r"|\.open\s{0,20}\(\s{0,20}[\"'`][A-Za-z]{3,7}[\"'`]\s{0,20},"
                    r"|\$\.(?:post|get)\s{0,20}\(|(?<![\w$])axios(?:\.\w{3,5})?\s{0,20}\("
                    r"|(?:\$|jQuery)\.ajax\s{0,20}\()\s{0,20}")
AJAX_URL = re.compile(r"\burl\s{0,20}:\s{0,20}")
#code that reads what someone typed
TYPED_TEXT = re.compile(r"\.value\b|\.val\(\)|FormData\s{0,5}\(|\.serialize\w{0,10}\(|key(?:down|up|press)")
#code that sends the person to another page
MOVES_PAGE = re.compile(r"(?<![\w$])location(?:\.href)?\s{0,20}(?:=(?!=)|\.(?:replace|assign)\s{0,20}\()\s{0,20}")
MAKES_FILE = re.compile(r"new\s{1,5}(?:Blob|File)\s{0,20}\(|createObjectURL|msSave(?:OrOpen)?Blob")
CLICKS = re.compile(r"\.click\s{0,20}\(|dispatchEvent\s{0,20}\(")
SETS_DOWNLOAD = re.compile(r"\.download\s{0,20}=|[\"'`]download[\"'`]")
#a file's contents typed right into the code: Blob(["some text..."]) or a list of bytes
FILE_IN_CODE = re.compile(r"(?:Blob|File)\s{0,20}\(\s{0,20}\[\s{0,20}[\"'`][^\"'`]{20}"
                          r"|Uint8Array\s{0,20}\(\s{0,20}\[(?:\s{0,5}\w{1,4}\s{0,5},){20}")
BIG_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{1000,}")
#a list of at least 100 numbers: [59,111,...
NUMBER_LIST = re.compile(r"\[\s{0,20}(?:(?:0x[0-9a-fA-F]{1,4}|\d{1,5})\s{0,5},\s{0,5}){99,}")
#code that puts something it worked out (not a plain string) into the page
WRITES_RESULT = re.compile(r"(?:document\.write(?:ln)?\s{0,20}\(|(?:inner|outer)HTML\s{0,20}\+?=(?!=)"
                           r"|(?<![\w$])eval\s{0,20}\()(?!\s{0,20}[\"'`])")
TELEGRAM_BOT = "api.telegram.org/bot"

#Turn one JavaScript escape code into its letter. Ex: '\x41' and '\u0041' give 'A'
def jsEscapeToLetter(match):
    code = match.group(1)
    if len(code) > 1:
        return chr(int(code[1:], 16))
    return {"n": "\n", "r": "\r", "t": "\t"}.get(code, code)

def decodeJsEscapes(s):
    if "\\" not in s:
        return s
    return re.sub(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[\s\S])", jsEscapeToLetter, s)

#Return the text of the string that starts at code[pos] and where it ends, or None if it
#never ends.
def readString(code, pos):
    quote = code[pos]
    end = code.find(quote, pos + 1)
    while end != -1:
        slashes = 0                          # an odd number of '\' before it means the
        while code[end - 1 - slashes] == "\\":         # quote is part of the text
            slashes += 1
        if slashes % 2 == 0:
            return decodeJsEscapes(code[pos + 1:end]), end + 1
        end = code.find(quote, end + 1)
    return None

#Undo base64. Returns the text, or None if it isn't base64. (latin-1 keeps every byte)
def decodeBase64(s):
    s = re.sub(r"\s", "", s).rstrip("=")
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except ValueError:
        return None
    return raw.decode("latin-1")

#Undo percent-encoding, including JavaScript's '%u0041'. Ex: '%3Cform%3E' gives '<form>'
def decodePercent(s):
    s = re.sub(r"%u([0-9A-Fa-f]{4})", hexToLetter, s)
    return urllib.parse.unquote(s, errors="replace")

#Join pieces of text, and count it against the joining limit.
def joinPieces(pieces, found):
    if len(pieces) == 1:
        return pieces[0]
    size = sum(len(piece) for piece in pieces)
    if size > found["joinLeft"]:
        found["cutShort"] = True
        return pieces[0]
    found["joinLeft"] -= size
    return "".join(pieces)

#Work out the text at code[pos] without running anything: one or more pieces joined
#with +. It stops at the first piece it doesn't understand. Returns None if that's the
#very first one.
#Ex: with a = 'aG' and c = 'k=' seen earlier, at 'atob(a+c)' it gives 'hi'
#known = {"names": variables seen so far, "done" and "strings": answers already worked out}
def readCodeText(code, pos, known, found, nesting=0):
    return readCodeSum(code, pos, known, found, nesting)[0]

#Same, but returns (the text or None, where it ends).
def readCodeSum(code, pos, known, found, nesting):
    pieces = []
    while True:
        text, end = readCodePiece(code, pos, known, found, nesting)
        if text is None:
            break
        pieces.append(text)
        plus = PLUS_SIGN.match(code, end)
        if plus is None or outOfTime(found):
            break
        pos = plus.end()
    if pieces == []:
        return None, end
    return joinPieces(pieces, found), end

#Work out one piece: a plain string, a variable holding one, one of the decoders above
#(even inside each other), or something in parentheses. Returns (its text or None, where
#it ends).
def readCodePiece(code, pos, known, found, nesting=0):
    if pos >= len(code) or nesting > MAX_CODE_NESTING:
        return None, len(code)
    if pos in known["strings"]:
        return known["strings"][pos]
    if pos in known["done"]:
        return known["done"][pos]
    if STRING_START.match(code, pos):
        #strings never change, so they're only decoded once per script
        known["strings"][pos] = readString(code, pos) or (None, len(code))
        return known["strings"][pos]
    result = (None, len(code))
    decoder = DECODER.match(code, pos)
    name = CODE_NAME.match(code, pos)
    if decoder is not None:
        result = runDecoder(decoder, code, known, found, nesting)
    elif code[pos] == "(":
        text, end = readCodeSum(code, pos + 1, known, found, nesting + 1)
        result = (text, endOfCall(code, end))
    elif name is not None:
        if name.group() in ("window", "self") and code[name.end():name.end() + 1] == ".":
            result = readCodePiece(code, name.end() + 1, known, found, nesting + 1)
        elif name.group() in known["names"]:
            pieces = known["names"][name.group()]
            text = joinPieces(pieces, found)
            pieces[:] = [text]               # joined once, then remembered
            result = (text, name.end())
    known["done"][pos] = result
    return result

#Return where a call ends (after its ')'), or the end of the code if there's more in it
#than Cheztrap understood.
def endOfCall(code, pos):
    close = CLOSE_PAREN.match(code, pos)
    return len(code) if close is None else close.end()

#Work out what one decoder call gives, and count it against the decoding limit.
#Returns (the text or None, where the call ends).
def runDecoder(decoder, code, known, found, nesting):
    kind = decoder.group(1)
    if kind == "String.fromCharCode":        # a list of letter numbers: 60, 102, 0x6f...
        match = re.compile(r"[\s,0-9a-fA-Fx]*").match(code, decoder.end())
        numbers = match.group()
        end = endOfCall(code, match.end())
        if not useDecoding(len(numbers), found):
            return None, end
        letters = []
        for number in re.findall(r"0x[0-9a-fA-F]{1,5}|\b\d{1,6}\b", numbers):
            letters.append(chr(int(number, 0 if "x" in number else 10) & 0xFFFF))
        return "".join(letters), end
    inner, end = readCodeSum(code, decoder.end(), known, found, nesting + 1)
    end = endOfCall(code, end)
    if inner is None or kind in ("eval", "escape"):    # these don't decode anything
        return inner, end
    if not useDecoding(len(inner), found):
        return None, end
    if kind == "atob":
        return decodeBase64(inner), end
    return decodePercent(inner), end

#Count size letters against the decoding limit. Returns False if that's too many, which
#stops all decoding for this file.
def useDecoding(size, found):
    if size > found["decodeLeft"]:
        found["decodeLeft"] = 0
        found["cutShort"] = True
        return False
    found["decodeLeft"] -= size
    return True

#Go through the places a pattern matches, stopping at the limits.
def findSpots(pattern, code, found):
    count = 0
    if outOfTime(found):                     # don't even start another search
        return
    for match in pattern.finditer(code):
        count += 1
        if count > MAX_CODE_SPOTS:
            found["cutShort"] = True
            return
        if outOfTime(found):
            return
        yield match

#Return True if the pattern is found close to the spot from start to end.
def isNear(pattern, code, start, end):
    return pattern.search(code[max(0, start - NEAR_CODE):end + NEAR_CODE]) is not None

#Return True if decoded text looks like a web page or code (not a picture, or plain data).
def looksLikeCode(text):
    start = text[:5000]
    return "\x00" not in start and re.search(r"<[A-Za-z!/]|[\w$]\s?\(|\w\s?=\s?[\"'\w]", start) is not None

#Remember what every variable in a script holds, so 'document.write(atob(a + c))' can be
#worked out. Handles 'a = ...' and 'a += ...'.
def readVariables(code, known, found):
    count = 0
    for match in ASSIGNMENT.finditer(code):
        count += 1
        if count % 100 == 0 and outOfTime(found):
            return
        value = readCodeText(code, match.end(), known, found)
        if value is None:
            continue
        if match.group(2) == "+" and match.group(1) in known["names"]:
            known["names"][match.group(1)].append(value)
        else:
            known["names"][match.group(1)] = [value]

#Return True if the code turns a long list of numbers into letters and writes them to the
#page. Cheztrap doesn't run code, so it can't read the result, but hiding a page
#this way is a warning sign by itself. All three parts have to be close together, since
#a big normal script can have each of them somewhere.
def buildsPageFromNumbers(code, found):
    if "fromCharCode" not in code or outOfTime(found):
        return False
    short = NUMBER_LIST.sub("[NUMBERLIST", code)       # so a long list isn't "far apart"
    for match in findSpots(re.compile(r"\[NUMBERLIST"), short, found):
        if (isNear(re.compile("fromCharCode"), short, match.start(), match.end())
                and isNear(WRITES_RESULT, short, match.start(), match.end())):
            return True
    return False

#Read one script and add what it does to found. Returns the pages and code it was hiding.
def readScript(code, found):
    if outOfTime(found):
        return []
    #scripts split words up to hide them: "https://ev" + "il.example" becomes one string
    code = re.sub(r"\"\s{0,20}\+\s{0,20}\"|'\s{0,20}\+\s{0,20}'", "", code)
    known = {"names": {}, "done": {}, "strings": {}}
    readVariables(code, known, found)
    known["done"] = {}                       # look again, now that every variable is known

    #hidden text: decode it, and hand it back to be checked like a page of its own
    layers = {}                              # (a dictionary, so finding repeats is instant)
    decodedText = False
    decodedAddresses = []
    for match in findSpots(DECODER, code, found):
        text = readCodePiece(code, match.start(), known, found)[0]
        if text is None or match.group(1) in ("eval", "escape"):
            continue
        decodedText = decodedText or len(text) >= 16
        decodedAddresses.append(text[:300])
        if len(text) >= 20 and text not in layers and looksLikeCode(text):
            layers[text] = True
            if len(text) >= MIN_HIDDEN_BLOCK:
                found["hiddenBlock"] = True
    for match in findSpots(PAGE_WRITER, code, found):
        text = readCodeText(code, match.end(), known, found)
        if text is not None and text not in layers and looksLikeCode(text):
            layers[text] = True
            if len(text) >= MIN_PLAIN_BLOCK:
                found["hiddenBlock"] = True
    if buildsPageFromNumbers(code, found):
        found["numberPage"] = True

    #code that sends what was typed. It only counts when the code also reads typed
    #text close by, so a visitor counter that calls fetch() isn't flagged
    if TELEGRAM_BOT in code.lower() or any(TELEGRAM_BOT in a.lower() for a in decodedAddresses):
        found["telegram"] = True
    for match in findSpots(SENDER, code, found):
        start = match.end()
        if "ajax" in match.group():          # $.ajax({type: "POST", url: address})
            url = AJAX_URL.search(code, start, start + 300)
            if url is None:
                continue
            start = url.end()
        host = outsideHost(readCodeText(code, start, known, found) or "")
        if host is not None and isNear(TYPED_TEXT, code, match.start(), match.end()):
            addOnce(found["codeHosts"], host)

    for match in findSpots(MOVES_PAGE, code, found):
        address = readCodeText(code, match.end(), known, found)
        addOnce(found["redirectHosts"], outsideHost(address or ""))

    if outOfTime(found):
        return list(layers)
    #HTML smuggling: make a file, then click its download link. Long base64 is
    #shortened first, so a big file in the middle doesn't push the two apart
    short = BIG_BASE64.sub("BIGBASE64", code)
    hasBase64 = re.search(r"(?<!base64,)BIGBASE64", short) is not None
    if CLICKS.search(short):
        found["selfClick"] = True
    for match in findSpots(MAKES_FILE, short, found):
        clicks = (isNear(CLICKS, short, match.start(), match.end())
                  and isNear(SETS_DOWNLOAD, short, match.start(), match.end()))
        if clicks or match.group().startswith("msSave"):
            found["buildsFile"] = True
            if decodedText or hasBase64 or isNear(FILE_IN_CODE, short, match.start(), match.end()):
                found["storedFile"] = True
    return list(layers)

#Turn a 'data:text/html;base64,...' address into the page it holds. Anything else (like
#an iframe's srcdoc, which is already a page) is returned as it is.
def openDataPage(text, found):
    if not text[:40].strip().lower().startswith("data:"):
        return text
    header, comma, body = text.partition(",")
    if not useDecoding(len(body), found):
        return ""
    body = decodePercent(body)
    if "base64" in header.lower():
        body = decodeBase64(body) or ""
    if len(body) >= MIN_HIDDEN_BLOCK and looksLikeCode(body):
        found["hiddenBlock"] = True
    return body

#Return the page's bytes as text. (Pages can be saved as UTF-16, which starts with a mark.)
def pageText(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")

#Read the page, then everything hidden in it, layer by layer. Returns what was found.
def readAllLayers(data, isSvg):
    found = newPageFindings()
    texts = [pageText(scanPart(data))]
    seen = set()
    for layer in range(MAX_PAGE_LAYERS + 1):           # layer 0 is the page itself
        nextTexts = []
        for text in texts:
            if text in seen:
                continue
            if outOfTime(found):
                return found
            seen.add(text)
            scripts, pages = readPage(text, found, layer == 0 and isSvg)
            if layer == 0 and isSvg and scripts != []:
                found["svgScript"] = True
            #decoded text that doesn't start with a tag is code, not a page
            if layer > 0 and not text.lstrip().startswith("<"):
                scripts.append(text)
            for page in pages:
                nextTexts.append(openDataPage(page, found))
            for script in scripts:
                nextTexts.extend(readScript(script, found))
        texts = nextTexts
    if any(text not in seen for text in texts):        # still more hidden underneath
        found["cutShort"] = True
    return found

################################################################################
# Check 14 (continued): turning what was found into reasons
################################################################################
#Return the brands named next to a password box, as items of PAGE_BRANDS.
def brandsNamed(brandText):
    text = " ".join(" ".join(brandText).lower().split())
    text = re.sub(BRAND_MENTIONS, " ", text)
    named = []
    for brand in PAGE_BRANDS:
        if any(re.search(r"\b" + re.escape(word) + r"\b", text) for word in brand[1]):
            named.append(brand)
    return named

#Return True if host is one of the sites, or a part of one. Ex: 'www.paypal.com' belongs
#to 'paypal.com', but 'paypal.com.evil.example' doesn't.
def belongsTo(host, sites):
    return any(host == site or host.endswith("." + site) for site in sites)

#Return True if every host is a bare IP address that check 7 already gave points for
#("Calls a shady server"), so a weak sign here shouldn't count it a second time.
def alreadyCounted(hosts, data):
    return all(isIpAddress(host) and ("//" + host).encode() in data for host in hosts)

#Show server names so they can't be clicked. Ex: 'evil.example' gives 'evil[.]example'
def showHosts(hosts):
    return shortList([defangUrl(host) for host in hosts])

#Return a list of reasons if a web page looks like phishing (could be empty).
def checkWebPage(filename, data):
    exts = getExtensions(filename)
    ext = exts[-1] if exts != [] else ""
    if ext not in WEB_PAGE_EXTS and not isWebPage(data):
        return []
    found = readAllLayers(data, ext == "svg")
    #everything private it asks for, Ex: ['password', 'card number']
    asksFor = (["password"] if found["hasPassword"] else []) + found["secrets"]

    #a brand's own website getting the password isn't a scam, so those are left out
    brands = brandsNamed(found["brandText"])
    ownSites = [site for name, words, sites in brands for site in sites]
    formHosts = [h for h in found["formHosts"] if not belongsTo(h, ownSites)]
    secretHosts = [h for h in found["secretHosts"] if not belongsTo(h, ownSites)]
    codeHosts = [h for h in found["codeHosts"] if not belongsTo(h, ownSites)]
    #the Telegram bot has its own reason below, so don't report it twice
    codeHosts = [h for h in codeHosts if h != "api.telegram.org"]
    #rules.txt already looks for Telegram bots in program files (like .hta)
    telegram = found["telegram"] and not (isProgram(filename, data)
                                          and TELEGRAM_BOT.encode() in data.lower())
    reasons = []

    if formHosts != []:
        reasons.append({"title": "Sends a password to an outside address",
                        "detail": f"It has a password box, and what you type goes to {showHosts(formHosts)}. Fake login pages work this way. A saved copy of a real login page can look the same, so this isn't proof, but don't type a password into a page that came as a file.",
                        "points": 50})
    if secretHosts != []:
        reasons.append({"title": "Sends card or ID numbers to an outside address",
                        "detail": f"It asks for your {shortList(found['secrets'])}, and what you type goes to {showHosts(secretHosts)}. Fake payment and 'verify your identity' pages work this way. A saved copy of a real checkout page can look the same, so this isn't proof, but don't fill in a page that came as a file.",
                        "points": 50})
    if codeHosts != []:
        if asksFor != []:
            reasons.append({"title": "Code sends what you type",
                            "detail": f"It asks for your {shortList(asksFor)}, and its code reads what's typed and contacts {showHosts(codeHosts)}. Fake login pages do this to copy passwords without a normal form. A saved copy of a real login page can look the same.",
                            "points": 50})
        else:
            reasons.append({"title": "Code sends what you type",
                            "detail": f"Its code reads what's typed and contacts {showHosts(codeHosts)}. Search boxes and contact forms do this too, so it's a small warning.",
                            "points": 0 if alreadyCounted(codeHosts, data) else 10})
    if telegram:
        reasons.append({"title": "Sends data to a Telegram bot",
                        "detail": "Its code contacts a Telegram chat bot. Scammers use these to receive stolen passwords for free, and normal pages rarely need one.",
                        "points": 50 if asksFor != [] else 40})
    sendsAway = formHosts != [] or secretHosts != [] or codeHosts != [] or telegram
    if brands != [] and sendsAway:
        reasons.append({"title": "Uses a brand's name but sends elsewhere",
                        "detail": f"The page names {shortList([brand[0] for brand in brands])} next to a box for private information, but what you type goes to a different site. A real site that only mentions the brand could look the same.",
                        "points": 30})
    if found["hasPassword"] and not sendsAway:
        reasons.append({"title": "Has a password box",
                        "detail": "It asks for a password, but Cheztrap didn't find it going to a stranger's address. It could be a saved copy of a real login page. Real companies don't send login pages as files.",
                        "points": 15})

    #a file being built already explains any hidden block, so only one of them counts
    storedFile = found["storedFile"] or (found["downloadLink"] and found["selfClick"])
    if storedFile:
        reasons.append({"title": "Builds a file and downloads it",
                        "detail": "A file is stored inside the page, and its code can put it together and download it by itself. Attackers use this (\"HTML smuggling\") to get malware past email scanners. Some real pages have an export button that works the same way.",
                        "points": 50})
    elif found["buildsFile"]:
        reasons.append({"title": "Builds a file and downloads it",
                        "detail": "Its code can build a file and download it by itself. Export buttons on normal pages do this too, so it's a small warning.",
                        "points": 20})
    if found["numberPage"]:
        reasons.append({"title": "Hides part of the page",
                        "detail": "Its code turns a long list of numbers into letters and writes them to the page. Cheztrap never runs code, so it can't see what the numbers say. Normal pages don't need to hide their contents like this.",
                        "points": 30})
    elif found["hiddenBlock"] and not storedFile:
        reasons.append({"title": "Hides part of the page",
                        "detail": "A large part of the page is kept in code and only shows up when it's opened, so scanners can't read it easily. Cheztrap decoded what it could and checked that too.",
                        "points": 20})
    if found["redirectHosts"] != []:
        reasons.append({"title": "Sends you to another site",
                        "detail": f"It can send you straight to {showHosts(found['redirectHosts'])}. Harmless files do this too, so it's a small warning.",
                        "points": 0 if alreadyCounted(found["redirectHosts"], data) else 10})
    if found["frameHosts"] != [] and found["letters"] < FEW_LETTERS:
        reasons.append({"title": "Only shows another website",
                        "detail": f"The page is almost empty, except for a full-screen window showing {showHosts(found['frameHosts'])}. A fake login page can be shown this way, so the file itself looks clean. Some companies' pages do this too, so check the address before you type anything.",
                        "points": 25})
    if found["cutShort"]:
        reasons.append({"title": "Couldn't read the whole page",
                        "detail": "Cheztrap had to stop before the end, because the page is broken, too complicated, or hides things too many layers deep. Something could be in the part it didn't read. Pages are sometimes broken on purpose to stop scanners.",
                        "points": 25})
    if found["svgScript"]:
        reasons.append({"title": "Picture that runs code",
                        "detail": "It's an .svg picture with code inside, which runs when it's opened in a browser. Most pictures have no code, and phishing emails use this trick. Some interactive charts have code too.",
                        "points": 30})
    return reasons
