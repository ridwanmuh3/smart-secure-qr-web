interface DatabaseError {
  code?: string
  message?: string
  details?: string
  hint?: string
}

interface DatabaseFailure {
  statusCode: number
  message: string
}

/** Convert Supabase/PostgREST failures into actionable server responses. */
export function classifyDatabaseError(
  error: DatabaseError,
  operation: string,
): DatabaseFailure {
  const code = error.code || ''
  const detail = `${error.message || ''} ${error.details || ''}`.toLowerCase()

  if (
    ['PGRST202', 'PGRST204', '42P01', '42703', '42883'].includes(code) ||
    detail.includes('schema cache') ||
    detail.includes('does not exist')
  ) {
    return {
      statusCode: 503,
      message:
        `Database schema is outdated for ${operation}. Apply Supabase migrations 001-008 in order.`,
    }
  }

  if (
    code === '42501' ||
    detail.includes('row-level security') ||
    detail.includes('permission denied')
  ) {
    return {
      statusCode: 503,
      message:
        `Supabase server credential lacks service-role access for ${operation}.`,
    }
  }

  if (code === '23503') {
    return {
      statusCode: 409,
      message: `Referenced record is unavailable for ${operation}.`,
    }
  }

  return {
    statusCode: 500,
    message: `Database operation failed while trying to ${operation}.`,
  }
}

/** Log full server detail and return sanitized database error to client. */
export function failDatabase(error: DatabaseError, operation: string): never {
  const failure = classifyDatabaseError(error, operation)
  console.error(`Database error during ${operation}:`, {
    code: error.code,
    message: error.message,
    details: error.details,
    hint: error.hint,
  })
  return fail(failure.message, failure.statusCode)
}
