'use strict';
// ════════════════════════════════════════════════════════════════════════════
// file-format.js — what a file is, for code that runs after detection.
//
// `RendererRegistry.detect()` decides a file's format from its bytes first
// (magic), then its name, then a text sniff, and the result is stamped on
// `app.currentResult.dispatchId`. Samples usually arrive named by hash, so
// anything that runs after detection must ask for that format and never
// re-derive it from the file name: a `.lnk` saved as `5f3c9a…` is still a
// shortcut.
//
//   FileFormat.ext(name)          the extension, or '' when the name has no
//                                 dot (a file called `csv` has none).
//   FileFormat.label(name, id)    a display name: the extension's own label
//                                 when it has one ("Word Macro-Enabled
//                                 Document") and the detected format is
//                                 one that claims it, else the detected
//                                 format's.
//   FileFormat.typeTag(name, id)  a short machine tag for exports: the
//                                 extension when there is one, else the
//                                 detected format id.
// ════════════════════════════════════════════════════════════════════════════

const FileFormat = (() => {
  // By extension: finer than the format (docx vs docm share a renderer).
  const EXT_LABEL = Object.freeze({
    docx: 'Word Document', docm: 'Word Macro-Enabled Document',
    xlsx: 'Excel Workbook', xlsm: 'Excel Macro-Enabled Workbook',
    xls: 'Excel 97-2003 Workbook', ods: 'OpenDocument Spreadsheet',
    pptx: 'PowerPoint Presentation', pptm: 'PowerPoint Macro-Enabled Presentation',
    csv: 'Comma-Separated Values', tsv: 'Tab-Separated Values',
    doc: 'Word 97-2003 Document', msg: 'Outlook Message', eml: 'Email Message',
    lnk: 'Windows Shortcut', hta: 'HTML Application', pdf: 'PDF Document',
    rtf: 'Rich Text Format', html: 'HTML Document', htm: 'HTML Document',
    one: 'OneNote Document', iso: 'Disk Image (ISO)', img: 'Disk Image (IMG)',
    zip: 'ZIP Archive', rar: 'RAR Archive', '7z': '7-Zip Archive',
    wsf: 'Windows Script File', url: 'Internet Shortcut', svg: 'SVG Image',
    iqy: 'Internet Query File', slk: 'Symbolic Link File',
    evtx: 'Windows Event Log', sqlite: 'SQLite Database', db: 'SQLite Database',
    exe: 'PE Executable', dll: 'PE Dynamic Library', sys: 'PE Driver',
    elf: 'ELF Binary', so: 'ELF Shared Object', jar: 'Java Archive',
    class: 'Java Class', pem: 'PEM Certificate', der: 'DER Certificate',
    crt: 'X.509 Certificate', cer: 'X.509 Certificate',
    p12: 'PKCS#12 Keystore', pfx: 'PKCS#12 Keystore',
    war: 'Java WAR', ear: 'Java EAR', msi: 'Windows Installer',
    reg: 'Registry File', inf: 'INF File', sct: 'Scriptlet',
    scpt: 'Compiled AppleScript', applescript: 'AppleScript Source',
    jxa: 'JavaScript for Automation', plist: 'Property List',
    odt: 'OpenDocument Text', odp: 'OpenDocument Presentation',
    ppt: 'PowerPoint 97-2003', dylib: 'Mach-O Dynamic Library',
    bundle: 'Mach-O Bundle', o: 'Object File', cab: 'Cabinet Archive',
    gz: 'Gzip Archive', tgz: 'Tar Gzip Archive', tar: 'Tar Archive',
  });

  // By detected format (`dispatchId`): used when the name says nothing.
  const FORMAT_LABEL = Object.freeze({
    folder: 'Folder', timeline: 'Timeline', msg: 'Outlook Message', msi: 'Windows Installer',
    doc: 'Word 97-2003 Document', xls: 'Excel 97-2003 Workbook',
    ppt: 'PowerPoint 97-2003', msix: 'MSIX / App Installer Package',
    browserext: 'Browser Extension', jar: 'Java Archive',
    docx: 'Word Document', xlsx: 'Excel Workbook', pptx: 'PowerPoint Presentation',
    odt: 'OpenDocument Text', odp: 'OpenDocument Presentation',
    ods: 'OpenDocument Spreadsheet', sqlite: 'SQLite Database',
    evtx: 'Windows Event Log', lnk: 'Windows Shortcut', pdf: 'PDF Document',
    onenote: 'OneNote Document', iso: 'Disk Image (ISO)',
    dmg: 'Apple Disk Image', pkg: 'macOS Installer Package',
    scpt: 'AppleScript', plist: 'Property List', pgp: 'OpenPGP Data',
    x509: 'X.509 Certificate', pe: 'PE Executable', elf: 'ELF Binary',
    macho: 'Mach-O Binary', image: 'Image', cab: 'Cabinet Archive',
    rar: 'RAR Archive', sevenz: '7-Zip Archive', npm: 'npm Package',
    zip: 'Archive', rtf: 'Rich Text Format', svg: 'SVG Image',
    hta: 'HTML Application', html: 'HTML Document', eml: 'Email Message',
    url: 'Internet Shortcut', ics: 'Calendar File', reg: 'Registry File',
    inf: 'INF / Scriptlet File', iqyslk: 'Internet Query / SYLK File',
    scf: 'Shell Command File', libraryms: 'Windows Library File',
    mof: 'Managed Object Format', xslt: 'XSLT Stylesheet',
    wasm: 'WebAssembly Module', pcap: 'Packet Capture', pyc: 'Python Bytecode', a3x: 'Compiled AutoIt Script',
    wsf: 'Windows Script File', clickonce: 'ClickOnce Deployment',
    csv: 'Delimited Text', json: 'JSON Document', plaintext: 'Text',
  });

  function ext(name) {
    const n = String(name || '');
    const dot = n.lastIndexOf('.');
    // A leading dot is a hidden file (`.bashrc`), not an extension.
    return dot <= 0 ? '' : n.slice(dot + 1).toLowerCase();
  }

  // An extension an analyser claims, on bytes another one took (text
  // named `.exe`): the name's label is not what the file is.
  function disagrees(e, formatId) {
    if (!formatId || typeof RendererRegistry === 'undefined' || !Array.isArray(RendererRegistry.ENTRIES)) return false;
    const claim = RendererRegistry.ENTRIES.filter(x => Array.isArray(x.exts) && x.exts.includes(e));
    return claim.length > 0 && !claim.some(x => x.id === formatId);
  }

  function label(name, formatId) {
    const e = ext(name);
    if (e && EXT_LABEL[e] && !disagrees(e, formatId)) return EXT_LABEL[e];
    if (formatId && FORMAT_LABEL[formatId] && formatId !== 'plaintext') return FORMAT_LABEL[formatId];
    if (e) return e.toUpperCase() + ' File';
    return (formatId && FORMAT_LABEL[formatId]) || 'File';
  }

  function typeTag(name, formatId) {
    return ext(name) || formatId || '';
  }

  return Object.freeze({ ext, label, typeTag, disagrees, EXT_LABEL, FORMAT_LABEL });
})();
