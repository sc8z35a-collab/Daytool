import { jsonResponse } from '../env.js';

export function handleHealth(): Response {
  return jsonResponse({
    ok: true,
    service: 'daytool-api',
    timestamp: Date.now(),
  });
}
