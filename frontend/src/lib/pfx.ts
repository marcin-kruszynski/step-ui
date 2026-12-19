export function validatePFXPassword(password?: string) {
  if (!password || /[\r\n]|\p{White_Space}$/u.test(password) || password.includes('\0')) {
    return 'Enter a single-line PFX password without trailing whitespace.'
  }
  if (/[\u{10000}-\u{10ffff}]/u.test(password)) {
    return 'PFX passwords cannot contain characters above U+FFFF, such as most emoji.'
  }
  return true
}
