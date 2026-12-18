# File shredder

Overwrites one file with random data, then deletes it, so it cannot be brought back with a normal
"recover deleted files" tool. It **always asks first**, and the default answer is **No**.

## Use it

- **Tray:** right-click the shield icon > **Shred a file (asks first)...** > pick the file(s).
- **Right-click a file:** run once `powershell -NoProfile -ExecutionPolicy Bypass -File "Engine\File Shredder.ps1" -InstallSendTo`
  (your account only, no admin). Then right-click any file > **Send to** > **Shred this file (PC Security Toolkit)**.
  Remove it with `-RemoveSendTo`.
- **Command line:** `Engine\File Shredder.ps1 "C:\path\file.txt"`. Add `-Preview` to see exactly what
  would happen and change nothing. Add `-Passes 3` for more overwrites (1 to 3; one random pass is
  enough on modern drives).

## What it does, step by step

1. Checks the file is allowed (see below).
2. Shows a window with the file name, folder, size and warnings. **Yes** continues, anything else stops.
3. Overwrites every byte with random data, forcing it to disk.
4. Cuts the file to nothing and deletes **that same file** on the open handle (it does not go to the Recycle Bin).
5. Writes one line to `Logs\Shredder\shredder.log`: the time, the result, the size and the file
   **name only** (never the folder). That log stays on this PC.

## What it will not touch

Windows and program folders, `ProgramData`, the toolkit's own files, your Windows profile data,
drive roots and whole folders, shortcuts and links (it never follows them), network shares, and
files that something else has open (it tells you and leaves the file as it was).

## What it cannot promise (it tells you every time)

- **SSDs, USB sticks and memory cards** can keep old copies of data that overwriting cannot reach.
  The shredder still makes the file unreadable by normal means. **BitLocker** (full-disk
  encryption) is the real protection for those.
- **Cloud folders** (OneDrive, Dropbox, Google Drive, iCloud) keep copies and older versions
  online. Delete the file in the cloud service too.
- **Recycle Bin, backups, File History and older copies** of the file are not touched.
- **Same file as confirmed.** When you click Yes, the shredder remembers which file it is (drive and file number). Right before overwriting it checks, on the very file handle it is about to write to, that it is still that file, in the same place, with one name. If the file was swapped or given a second name in the meantime, nothing is shredded. A read-only mark is only cleared after that check, and the final delete is made on the same handle, never by file name. If Windows gives the file no unique identity, it is refused rather than skipped.
- A file with several names on the drive (hard links) is **refused**, because shredding it would destroy the data behind all of its names.
- Before anything else the shredder asks Windows where the file really is (after short 8.3 names, `..` in the path, and links or junctions in any parent folder are followed). The protected-folder check runs on that real place, so a path that merely *looks* harmless cannot reach Windows or program files.

## Tested

`Tests/File Shredder Tests.ps1` (in CI) shreds only fake files in a new temp folder: the old bytes
are really gone (including the odd last bytes of a 3 MB file), read-only and empty files work, a file
in use is refused and left intact, a junction is never followed, Windows and toolkit files are
refused, and the Yes/No window always comes first. It was also run on a real PC: the window
defaulted to No, answering No left the file untouched, and answering Yes removed it with nothing left
behind in the folder.
