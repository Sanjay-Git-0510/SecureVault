// Friendly file-type label for the file picker (the backend also detects magic bytes).

const BY_EXTENSION = {
  pdf: 'PDF document', txt: 'Text file', md: 'Markdown', csv: 'CSV data', json: 'JSON data',
  png: 'PNG image', jpg: 'JPEG image', jpeg: 'JPEG image', gif: 'GIF image', webp: 'WebP image', svg: 'SVG image',
  zip: 'ZIP archive', gz: 'GZIP archive', '7z': '7-Zip archive', rar: 'RAR archive', tar: 'TAR archive',
  docx: 'Word document', xlsx: 'Excel workbook', pptx: 'PowerPoint presentation',
  doc: 'Word document (legacy)', xls: 'Excel workbook (legacy)', ppt: 'PowerPoint (legacy)',
  mp3: 'MP3 audio', wav: 'WAV audio', mp4: 'MP4 video', mov: 'QuickTime video',
  py: 'Python source', js: 'JavaScript source', html: 'HTML document', svault: 'SecureVault package',
  pem: 'PEM key', exe: 'Windows executable', bin: 'Binary data',
}

export function fileExtension(name = '') {
  const i = name.lastIndexOf('.')
  return i > 0 ? name.slice(i + 1).toLowerCase() : ''
}

export function describeFile(file) {
  const ext = fileExtension(file?.name)
  return BY_EXTENSION[ext] || (file?.type ? file.type : ext ? `${ext.toUpperCase()} file` : 'Unknown type')
}
