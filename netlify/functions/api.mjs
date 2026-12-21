import { getDatabase } from '@netlify/database';
import { createHandler } from '../lib/activation.mjs';

let service;
export default async function (request, context) {
  try {
    if (!service) {
      const secret = process.env.IMRAN_SERVER_SECRET;
      const password = process.env.IMRAN_ADMIN_PASSWORD;
      if (!secret || secret.length < 32 || !password || password.length < 16) {
        return Response.json({detail:'Activation service configuration is incomplete.'},{status:503,headers:{'Cache-Control':'no-store'}});
      }
      const db = getDatabase();
      service = createHandler({query:(sql, params)=>db.pool.query(sql,params),secret,password,allowShort:process.env.IMRAN_ALLOW_SHORT_KEYS==='1'});
    }
    return await service(request, context);
  } catch {
    return Response.json({detail:'Activation service temporarily unavailable.'},{status:503,headers:{'Cache-Control':'no-store'}});
  }
}

export const config = {path:['/api/*','/health']};
