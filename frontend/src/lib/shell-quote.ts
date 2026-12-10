// Treat copied URLs and filenames as a single literal command argument.
export function shellQuote(value: string, powershell = false) {
  return "'" + value.replace(/'/g, powershell ? "''" : "'\\''") + "'"
}
