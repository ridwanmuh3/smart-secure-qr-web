import { fail } from './response'

interface DatabaseError {
  code?: string
  message?: string
  details?: string
  detail?: string
  hint?: string
}

interface DatabaseFailure {
  statusCode: number
  message: string
}

/** Convert Postgres/Neon failures into actionable server responses. */
export function classifyDatabaseError(
  error: DatabaseError,
  operation: string,
): DatabaseFailure {
  const code = error.code || ''
  const detail = `${error.message || ''} ${error.details || ''} ${error.detail || ''}`.toLowerCase()

  if (
    ['42P01', '42703', '42883', '42P13'].includes(code) ||
    detail.includes('schema cache') ||
    detail.includes('does not exist')
  ) {
    return {
      statusCode: 503,
      message:
        `Database schema is outdated for ${operation}. Apply db/schema.sql.`,
    }
  }

  if (
    ['28P01', '28000'].includes(code) ||
    detail.includes('password authentication failed') ||
    detail.includes('invalid api key') ||
    detail.includes('invalid jwt') ||
    detail.includes('jwt expired')
  ) {
    return {
      statusCode: 503,
      message:
        `Neon database credentials are invalid for ${operation}. Check DATABASE_URL.`,
    }
  }

  if (
    ['ECONNREFUSED', 'ENOTFOUND', 'ETIMEDOUT', 'ECONNRESET'].includes(code) ||
    detail.includes('fetch failed') ||
    detail.includes('failed to fetch') ||
    detail.includes('network') ||
    detail.includes('connection')
  ) {
    return {
      statusCode: 503,
      message: `Neon database is unreachable while trying to ${operation}.`,
    }
  }

  if (code === '23502' || detail.includes('not-null constraint')) {
    return {
      statusCode: 503,
      message:
        `Database schema or existing data is inconsistent for ${operation}. Apply db/schema.sql.`,
    }
  }

  if (
    code === '42501' ||
    detail.includes('permission denied')
  ) {
    return {
      statusCode: 503,
      message:
        `Neon database role lacks required privileges for ${operation}.`,
    }
  }

  if (code === '23503') {
    return {
      statusCode: 409,
      message: `Referenced record is unavailable for ${operation}.`,
    }
  }

  if (code === '23505') {
    return {
      statusCode: 409,
      message: `Record already exists for ${operation}.`,
    }
  }

  if (code === '22001') {
    return {
      statusCode: 422,
      message: `Submitted value is too long for ${operation}.`,
    }
  }

  return {
    statusCode: 500,
    message:
      `Database operation failed while trying to ${operation}` +
      `${code ? ` (code ${code})` : ''}.`,
  }
}

/** Log full server detail and return sanitized database error to client. */
export function failDatabase(error: DatabaseError, operation: string): never {
  const failure = classifyDatabaseError(error, operation)
  console.error(`Database error during ${operation}:`, {
    code: error.code,
    message: error.message,
    details: error.details || error.detail,
    hint: error.hint,
  })
  return fail(failure.message, failure.statusCode)
}
