export interface SignerProfileInput {
  name: string
  role: string
  organization: string
  email: string
}

const FIELD_LIMITS = [
  ['signer_name', 'name', 160],
  ['signer_role', 'role', 160],
  ['organization_name', 'organization', 200],
  ['signer_email', 'email', 320],
] as const

/** Return API validation error for signer profile, or null when valid. */
export function validateSignerProfile(profile: SignerProfileInput): string | null {
  for (const [fieldName, profileKey, maxLength] of FIELD_LIMITS) {
    if (profile[profileKey].length > maxLength) {
      return `${fieldName} is too long (max ${maxLength} characters)`
    }
  }

  if (profile.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(profile.email)) {
    return 'signer_email is invalid'
  }

  return null
}
