import { google } from 'googleapis';
import { GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, PUBLIC_URL } from '../config';

// Lets an organization send invoice emails from its own Gmail address.
const GMAIL_SCOPES = ['https://mail.google.com/'];

function oauthClient() {
  return new google.auth.OAuth2(GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, `${PUBLIC_URL}/api/orgs/gmail/callback`);
}

export function gmailConnectUrl(orgId: string): string {
  return oauthClient().generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: GMAIL_SCOPES,
    state: orgId,
  });
}

export async function sendInvoiceEmail(refreshToken: string, raw: string): Promise<void> {
  const auth = oauthClient();
  auth.setCredentials({ refresh_token: refreshToken });
  await google.gmail({ version: 'v1', auth }).users.messages.send({ userId: 'me', requestBody: { raw } });
}
