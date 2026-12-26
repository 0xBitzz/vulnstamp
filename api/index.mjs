import { handleHttpRequest } from '../lib/http-router.mjs';

export default async function handler(req, res) {
  return await handleHttpRequest(req, res);
}
