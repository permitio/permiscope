import nodemailer from 'nodemailer';
import { MAIL_FROM, SMTP_URL } from '../config';

const transporter = nodemailer.createTransport(SMTP_URL);

export interface OutgoingMail {
  to: string;
  subject: string;
  text: string;
  html?: string;
}

export async function sendMail(message: OutgoingMail): Promise<string> {
  const info = await transporter.sendMail({ from: MAIL_FROM, ...message });
  return info.messageId;
}
