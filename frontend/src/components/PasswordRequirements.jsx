import './PasswordRequirements.css'

export function getPasswordRequirements(password) {
  const length = Array.from(password).length

  return [
    {
      label: 'Minimum 15 characters',
      valid: length >= 15,
    },
    {
      label: 'Maximum 128 characters',
      valid: length > 0 && length <= 128,
    },
    {
      label: 'At least one uppercase letter (A-Z)',
      valid: /[A-Z]/.test(password),
    },
    {
      label: 'At least one lowercase letter (a-z)',
      valid: /[a-z]/.test(password),
    },
    {
      label: 'At least one number (0-9)',
      valid: /[0-9]/.test(password),
    },
    {
      label: 'At least one special character',
      valid: Array.from(password).some(char => {
        const code = char.charCodeAt(0)
        return (
          (code >= 33 && code <= 47) ||
          (code >= 58 && code <= 64) ||
          (code >= 91 && code <= 96) ||
          (code >= 123 && code <= 126)
        )
      }),
    },
  ]
}

export function isPasswordValid(password) {
  return getPasswordRequirements(password)
    .every(requirement => requirement.valid)
}

export default function PasswordRequirements({
  password = '',
  confirmPassword = '',
}) {
  const requirements = getPasswordRequirements(password)
  const passed = requirements.filter(item => item.valid).length
  const complete = passed === requirements.length

  return (
    <div className="password-policy">
      <div className="password-policy-header">
        <span>Password Requirements</span>
        <span>{passed}/{requirements.length}</span>
      </div>

      <div className="password-policy-meter">
        {requirements.map((item, index) => (
          <span
            key={item.label}
            className={
              index < passed
                ? complete ? 'complete' : 'progress'
                : ''
            }
          />
        ))}
      </div>

      {requirements.map(item => (
        <div
          key={item.label}
          className={`password-rule ${item.valid ? 'valid' : ''}`}
        >
          <span>{item.valid ? '✓' : '○'}</span>
          <span>{item.label}</span>
        </div>
      ))}

      {confirmPassword.length > 0 && (
        <div
          className={`password-rule ${
            password === confirmPassword ? 'valid' : 'invalid'
          }`}
        >
          <span>{password === confirmPassword ? '✓' : '✕'}</span>
          <span>
            {password === confirmPassword
              ? 'Passwords match'
              : 'Passwords do not match'}
          </span>
        </div>
      )}

      {complete && (
        <div className="password-policy-success">
          All password requirements satisfied.
        </div>
      )}
    </div>
  )
}
