'use strict';

/** Error carrying a contract errorCode (and HTTP status where relevant). */
class ApiError extends Error {
  constructor(errorCode, message, status = 400) {
    super(message);
    this.name = 'ApiError';
    this.errorCode = errorCode;
    this.status = status;
  }
}

module.exports = { ApiError };
