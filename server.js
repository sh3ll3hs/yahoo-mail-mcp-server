#!/usr/bin/env node

/**
 * Yahoo Mail MCP Server with OAuth2 - A beginner-friendly introduction to MCP
 * This server provides read-only access to Yahoo Mail via OAuth2 and IMAP
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import Imap from 'imap';
import { simpleParser } from 'mailparser';
import nodemailer from 'nodemailer';
import MailComposer from 'nodemailer/lib/mail-composer';
import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import crypto from 'crypto';
import net from 'net';

// Load environment variables from .env file (for local development)
dotenv.config();

// OAuth token lifetimes (seconds). Override with env vars if needed.
const DEFAULT_ACCESS_TOKEN_TTL = 60 * 60;             // 1 hour
const DEFAULT_REFRESH_TOKEN_TTL = 30 * 24 * 60 * 60;  // 30 days

// Upper bound on recipients (to + cc + bcc) for one send_email call.
const MAX_SEND_RECIPIENTS = 25;

function ttlFromEnv(name, fallback) {
    const value = Number.parseInt(process.env[name] ?? '', 10);
    return Number.isFinite(value) && value > 0 ? value : fallback;
}

class YahooMailMCPServer {
    constructor() {
        this.server = new Server(
            {
                name: 'yahoo-mail-mcp',
                version: '3.0.0',
            },
            {
                capabilities: {
                    tools: {},
                },
            }
        );

        // Store active SSE transports (for routing messages)
        this.transports = new Map();

        // OAuth access and refresh tokens are stateless: each one is signed
        // with a key derived from OAUTH_CLIENT_SECRET and carries its own
        // expiry, so nothing is kept in memory and tokens stay valid across
        // restarts, redeploys and idle spin-downs. To revoke every issued
        // token at once, change OAUTH_CLIENT_SECRET.

        // Store authorization codes for OAuth authorization code flow
        // In production, use Redis with short TTL (60 seconds)
        this.authCodes = new Map();

        this.setupToolHandlers();
        this.setupErrorHandling();
    }

    /**
     * Key used to sign OAuth tokens, derived from OAUTH_CLIENT_SECRET.
     * Returns null when OAuth is not configured.
     */
    getTokenSigningKey() {
        const secret = process.env.OAUTH_CLIENT_SECRET;
        if (!secret) return null;
        return crypto.createHmac('sha256', secret)
            .update('yahoo-mail-mcp/token-signing/v1')
            .digest();
    }

    /**
     * Create a signed token of the given type ('access' or 'refresh').
     * Format: base64url(JSON payload) + '.' + base64url(HMAC-SHA256)
     */
    signToken(type, ttlSeconds, scope = 'mcp') {
        const key = this.getTokenSigningKey();
        if (!key) throw new Error('OAuth not configured: cannot sign tokens');

        const now = Math.floor(Date.now() / 1000);
        const payload = {
            typ: type,
            scope,
            iat: now,
            exp: now + ttlSeconds,
            jti: crypto.randomBytes(16).toString('hex')
        };
        const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
        const signature = crypto.createHmac('sha256', key).update(body).digest('base64url');
        return `${body}.${signature}`;
    }

    /**
     * Verify a signed token. Returns its payload when the signature is
     * valid, the type matches and it has not expired; otherwise null.
     */
    verifyToken(token, expectedType) {
        const key = this.getTokenSigningKey();
        if (!key || typeof token !== 'string') return null;

        const parts = token.split('.');
        if (parts.length !== 2) return null;
        const [body, signature] = parts;

        const expected = Buffer.from(
            crypto.createHmac('sha256', key).update(body).digest('base64url')
        );
        const given = Buffer.from(signature);
        if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
            return null;
        }

        let payload;
        try {
            payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
        } catch {
            return null;
        }

        if (!payload || payload.typ !== expectedType) return null;
        if (typeof payload.exp !== 'number' || payload.exp <= Math.floor(Date.now() / 1000)) {
            return null;
        }
        return payload;
    }

    /**
     * Build an OAuth token response. Refresh tokens are issued for the
     * authorization_code and refresh_token grants only.
     */
    issueTokens(scope = 'mcp', { withRefreshToken = false } = {}) {
        const accessTtl = ttlFromEnv('ACCESS_TOKEN_TTL_SECONDS', DEFAULT_ACCESS_TOKEN_TTL);
        const response = {
            access_token: this.signToken('access', accessTtl, scope),
            token_type: 'Bearer',
            expires_in: accessTtl,
            scope
        };
        if (withRefreshToken) {
            const refreshTtl = ttlFromEnv('REFRESH_TOKEN_TTL_SECONDS', DEFAULT_REFRESH_TOKEN_TTL);
            response.refresh_token = this.signToken('refresh', refreshTtl, scope);
        }
        return response;
    }

    /**
     * Build a separate MCP server instance with the same tools. The
     * Streamable HTTP endpoint (/mcp) uses one per request, so that requests
     * never share a transport.
     */
    createMcpServer() {
        const server = new Server(
            {
                name: 'yahoo-mail-mcp',
                version: '3.0.0',
            },
            {
                capabilities: {
                    tools: {},
                },
            }
        );

        this.setupToolHandlers(server);
        server.onerror = (error) => {
            console.error('[MCP Error]', error);
        };
        return server;
    }

    /**
     * Setup MCP tool handlers
     */
    setupToolHandlers(server = this.server) {
        // Handle tool listing
        server.setRequestHandler(ListToolsRequestSchema, async () => {
            return {
                tools: [
                    {
                        name: 'list_emails',
                        description: 'List recent emails from a Yahoo Mail folder. Returns UIDs (permanent identifiers) and enriched metadata including size, flags, and attachment status.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                count: {
                                    type: 'number',
                                    description: 'Number of emails to retrieve (default: 10, max: 50)',
                                    default: 10
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder to list emails from (default: INBOX). Use list_folders to see available folders.',
                                    default: 'INBOX'
                                },
                                offset: {
                                    type: 'number',
                                    description: 'Number of emails to skip (for pagination, default: 0)',
                                    default: 0
                                }
                            }
                        }
                    },
                    {
                        name: 'read_email',
                        description: 'Read email content using UIDs (permanent identifiers). UIDs don\'t change when emails are deleted. Get UIDs from list_emails or search_emails.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to read. UIDs are permanent identifiers from list_emails.',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'search_emails',
                        description: 'Search emails using UIDs with advanced filters. Returns UIDs which are permanent identifiers that don\'t change when emails are deleted. Get UIDs from results for subsequent operations.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                query: {
                                    type: 'string',
                                    description: 'Search term for subject or sender (can be empty for date-only searches)',
                                    default: ''
                                },
                                count: {
                                    type: 'number',
                                    description: 'Number of results to return (default: 10, max: 50)',
                                    default: 10
                                },
                                dateFrom: {
                                    type: 'string',
                                    description: 'Filter emails from this date onwards (ISO 8601 or RFC 2822 format)',
                                    default: null
                                },
                                dateTo: {
                                    type: 'string',
                                    description: 'Filter emails up to this date (ISO 8601 or RFC 2822 format)',
                                    default: null
                                },
                                sender: {
                                    type: 'string',
                                    description: 'Filter by specific sender email address or name',
                                    default: null
                                },
                                unreadOnly: {
                                    type: 'boolean',
                                    description: 'Only return unread emails (default: false)',
                                    default: false
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder to search in (default: INBOX). Use list_folders to see available folders.',
                                    default: 'INBOX'
                                }
                            },
                            required: []
                        }
                    },
                    {
                        name: 'delete_emails',
                        description: 'Move emails to Trash folder using UIDs (soft delete, recoverable). UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to delete',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Source folder (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'archive_emails',
                        description: 'Move emails to Archive folder using UIDs for long-term storage. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to archive',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Source folder (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'mark_as_read',
                        description: 'Mark emails as read using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to mark as read',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'mark_as_unread',
                        description: 'Mark emails as unread using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to mark as unread',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'flag_emails',
                        description: 'Flag emails as important/starred using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to flag',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'unflag_emails',
                        description: 'Remove flag/star from emails using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to unflag',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'move_emails',
                        description: 'Move emails to a specified folder using UIDs. UIDs are permanent identifiers. Use list_folders to see available folders.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to move',
                                    minItems: 1
                                },
                                folderName: {
                                    type: 'string',
                                    description: 'Name of the destination folder (e.g., "Work", "Personal"). Use list_folders to see available folders.'
                                },
                                sourceFolder: {
                                    type: 'string',
                                    description: 'Source folder containing the emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids', 'folderName']
                        }
                    },
                    {
                        name: 'list_folders',
                        description: 'List all available IMAP folders/mailboxes in your Yahoo Mail account',
                        inputSchema: {
                            type: 'object',
                            properties: {}
                        }
                    },
                    {
                        name: 'create_draft',
                        description: 'Save an email as a draft in the Yahoo Mail Drafts folder. This does NOT send anything: the draft stays in Drafts until a person opens it in Yahoo Mail, reviews it and sends it. Set replyToUid to draft a reply to an existing email; the recipient, subject and threading headers are then filled in from that email. Attachments cannot be added by this tool and must be added in Yahoo Mail before sending.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                to: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'Recipient addresses ("name@example.com" or "Name <name@example.com>"). Optional when replyToUid is set (defaults to the original email\'s Reply-To, or its sender).'
                                },
                                cc: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'CC addresses (optional)'
                                },
                                bcc: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'BCC addresses (optional)'
                                },
                                subject: {
                                    type: 'string',
                                    description: 'Subject line. Optional when replyToUid is set (defaults to "Re: " plus the original subject).'
                                },
                                body: {
                                    type: 'string',
                                    description: 'Plain-text body of the email'
                                },
                                replyToUid: {
                                    type: 'number',
                                    description: 'UID of an existing email to reply to (from list_emails or search_emails). Omit for a new email.'
                                },
                                replyFolder: {
                                    type: 'string',
                                    description: 'Folder containing the email being replied to (default: INBOX)',
                                    default: 'INBOX'
                                },
                                includeOriginal: {
                                    type: 'boolean',
                                    description: 'When replying, quote the original message text below the body (default: true)',
                                    default: true
                                }
                            },
                            required: ['body']
                        },
                        annotations: {
                            title: 'Create draft',
                            readOnlyHint: false,
                            destructiveHint: false,
                            idempotentHint: false,
                            openWorldHint: false
                        }
                    },
                    {
                        name: 'send_email',
                        description: 'Send an email from the Yahoo Mail account immediately, through Yahoo\'s SMTP server. Sending cannot be undone, so use this only when the user has asked for the email to be sent and has seen its recipients and text; use create_draft instead when they should review it first. Set replyToUid to send a reply to an existing email; the recipient, subject and threading headers are then filled in from that email. Attachments are not supported.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                to: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'Recipient addresses ("name@example.com" or "Name <name@example.com>"). Optional when replyToUid is set (defaults to the original email\'s Reply-To, or its sender).'
                                },
                                cc: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'CC addresses (optional)'
                                },
                                bcc: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'BCC addresses (optional)'
                                },
                                subject: {
                                    type: 'string',
                                    description: 'Subject line. Optional when replyToUid is set (defaults to "Re: " plus the original subject).'
                                },
                                body: {
                                    type: 'string',
                                    description: 'Plain-text body of the email'
                                },
                                replyToUid: {
                                    type: 'number',
                                    description: 'UID of an existing email to reply to (from list_emails or search_emails). Omit for a new email.'
                                },
                                replyFolder: {
                                    type: 'string',
                                    description: 'Folder containing the email being replied to (default: INBOX)',
                                    default: 'INBOX'
                                },
                                includeOriginal: {
                                    type: 'boolean',
                                    description: 'When replying, quote the original message text below the body (default: true)',
                                    default: true
                                }
                            },
                            required: ['body']
                        },
                        annotations: {
                            title: 'Send email',
                            readOnlyHint: false,
                            destructiveHint: false,
                            idempotentHint: false,
                            openWorldHint: true
                        }
                    }
                ]
            };
        });

        // Handle tool execution
        server.setRequestHandler(CallToolRequestSchema, async (request) => {
            const { name, arguments: args } = request.params;

            try {
                switch (name) {
                    case 'list_emails':
                        return await this.listEmails(args?.count || 10, args?.folder || 'INBOX', args?.offset || 0);

                    case 'read_email':
                        return await this.readEmail(args.uids, args.folder);

                    case 'search_emails':
                        return await this.searchEmails(args?.query || '', {
                            count: args?.count || 10,
                            dateFrom: args?.dateFrom || null,
                            dateTo: args?.dateTo || null,
                            sender: args?.sender || null,
                            unreadOnly: args?.unreadOnly || false,
                            folder: args?.folder || 'INBOX'
                        });

                    case 'delete_emails':
                        return await this.deleteEmails(args.uids, args.folder);

                    case 'archive_emails':
                        return await this.archiveEmails(args.uids, args.folder);

                    case 'mark_as_read':
                        return await this.markAsRead(args.uids, args.folder);

                    case 'mark_as_unread':
                        return await this.markAsUnread(args.uids, args.folder);

                    case 'flag_emails':
                        return await this.flagEmails(args.uids, args.folder);

                    case 'unflag_emails':
                        return await this.unflagEmails(args.uids, args.folder);

                    case 'move_emails':
                        return await this.moveEmails(args.uids, args.folderName, args.sourceFolder);

                    case 'list_folders':
                        return await this.listFolders();

                    case 'create_draft':
                        return await this.createDraft(args || {});

                    case 'send_email':
                        return await this.sendEmail(args || {});

                    default:
                        throw new Error(`Unknown tool: ${name}`);
                }
            } catch (error) {
                return {
                    content: [
                        {
                            type: 'text',
                            text: `Error: ${error.message}`
                        }
                    ]
                };
            }
        });
    }

    /**
     * Create IMAP connection using app-specific password (like the working test script)
     */
    async createImapConnection() {
        return new Promise((resolve, reject) => {
            if (!process.env.YAHOO_EMAIL || !process.env.YAHOO_APP_PASSWORD) {
                const error = new Error('YAHOO_EMAIL or YAHOO_APP_PASSWORD environment variables are not set');
                console.error('[IMAP] Configuration error:', error.message);
                reject(error);
                return;
            }

            const imap = new Imap({
                user: process.env.YAHOO_EMAIL,
                password: process.env.YAHOO_APP_PASSWORD,
                host: 'imap.mail.yahoo.com',
                port: 993,
                tls: true,
                authTimeout: 30000,
                connTimeout: 30000,
                tlsOptions: {
                    rejectUnauthorized: true,
                    servername: 'imap.mail.yahoo.com',
                    minVersion: 'TLSv1.2'
                }
            });

            // Add connection timeout handler (35 seconds)
            const connectionTimeout = setTimeout(() => {
                console.error('[IMAP] Connection timeout after 35 seconds');
                imap.end();
                reject(new Error('Connection timed out. Service may have been sleeping (Render spindown). Please try again.'));
            }, 35000);

            imap.once('ready', () => {
                clearTimeout(connectionTimeout);
                resolve(imap);
            });

            imap.once('error', (err) => {
                clearTimeout(connectionTimeout);
                console.error('[IMAP] Connection error:', err.message);

                // Provide enhanced error messages based on error type
                let errorMessage = err.message;

                // Authentication errors
                if (err.message.includes('Invalid credentials') ||
                    err.message.includes('authentication failed') ||
                    err.message.includes('AUTHENTICATIONFAILED')) {
                    errorMessage = `Authentication failed: ${err.message}. Please check Yahoo Mail app password. Regenerate at https://login.yahoo.com/account/security`;
                }
                // Network/connection errors
                else if (err.message.includes('ENOTFOUND') ||
                         err.message.includes('ECONNREFUSED') ||
                         err.message.includes('ETIMEDOUT') ||
                         err.message.includes('getaddrinfo')) {
                    errorMessage = `Cannot connect to Yahoo Mail servers: ${err.message}. Check internet connection.`;
                }
                // Timeout errors
                else if (err.message.includes('Timed out') ||
                         err.message.includes('timeout')) {
                    errorMessage = `Connection timed out: ${err.message}. Service may have been sleeping (Render spindown). Please try again.`;
                }

                reject(new Error(errorMessage));
            });

            imap.connect();
        });
    }

    /**
     * List recent emails with enriched metadata
     */
    async listEmails(count = 10, folder = 'INBOX', offset = 0) {
        // Validate count parameter
        if (count < 1) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count must be at least 1'
                }]
            };
        }

        if (count > 50) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count cannot exceed 50 (use search or filters for larger results)'
                }]
            };
        }

        // Validate offset
        if (offset < 0) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: offset must be non-negative'
                }]
            };
        }

        const imap = await this.createImapConnection();

        return new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err, box) => {
                if (err) {
                    imap.end();
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const total = box.messages.total;

                if (total === 0) {
                    imap.end();
                    resolve({
                        content: [{
                            type: 'text',
                            text: JSON.stringify({
                                emails: [],
                                totalCount: 0,
                                offset: 0,
                                limit: count,
                                folder: folder
                            }, null, 2)
                        }]
                    });
                    return;
                }

                // Calculate range with offset
                // If total=100, offset=10, count=10: fetch messages 81-90 (reversed for newest first)
                const startSeq = Math.max(1, total - offset - count + 1);
                const endSeq = Math.max(1, total - offset);

                if (startSeq > endSeq) {
                    imap.end();
                    resolve({
                        content: [{
                            type: 'text',
                            text: JSON.stringify({
                                emails: [],
                                totalCount: total,
                                offset: offset,
                                limit: count,
                                folder: folder,
                                message: 'Offset exceeds available messages'
                            }, null, 2)
                        }]
                    });
                    return;
                }

                // Fetch with struct for attachments and size
                const fetch = imap.seq.fetch(`${startSeq}:${endSeq}`, {
                    bodies: 'HEADER.FIELDS (FROM TO SUBJECT DATE)',
                    struct: true,
                    size: true  // without this, attrs.size is undefined and size reports 0
                });

                const emails = [];

                fetch.on('message', (msg, seqno) => {
                    let header = '';
                    let attrs = null;

                    msg.on('body', (stream, info) => {
                        stream.on('data', (chunk) => {
                            header += chunk.toString('ascii');
                        });
                    });

                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });

                    msg.once('end', () => {
                        const parsed = Imap.parseHeader(header);

                        emails.push({
                            uid: attrs.uid,                          // NEW: Permanent UID
                            sequenceNumber: seqno,                   // Legacy reference
                            from: parsed.from?.[0] || 'Unknown',
                            subject: parsed.subject?.[0] || 'No Subject',
                            date: parsed.date?.[0] || 'Unknown Date',
                            size: attrs.size || 0,                   // NEW: Message size in bytes
                            flags: attrs.flags || [],                // NEW: IMAP flags
                            hasAttachments: this.hasAttachments(attrs.struct) // NEW
                        });
                    });
                });

                fetch.once('error', (err) => {
                    imap.end();
                    reject(err);
                });

                fetch.once('end', () => {
                    imap.end();

                    // Sort by sequence number (newest first)
                    emails.sort((a, b) => b.sequenceNumber - a.sequenceNumber);

                    resolve({
                        content: [{
                            type: 'text',
                            text: JSON.stringify({
                                emails: emails,
                                totalCount: total,
                                offset: offset,
                                limit: count,
                                folder: folder
                            }, null, 2)
                        }]
                    });
                });
            });
        });
    }

    /**
     * Read specific emails by UIDs (supports batch reading)
     */
    async readEmail(uids, folder = 'INBOX') {
        // Support both single number and array for backward compatibility
        if (!Array.isArray(uids)) {
            uids = [uids];
        }

        return this.readEmails(uids, folder);
    }

    /**
     * Search emails with advanced filters
     */
    async searchEmails(query, options = {}) {
        const {
            count = 10,
            dateFrom = null,
            dateTo = null,
            sender = null,
            unreadOnly = false,
            folder = 'INBOX'
        } = options;

        // Validate query parameter (allow empty for date-only searches)
        if (query === undefined || query === null) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: query is required (use empty string "" for searches without text criteria)'
                }]
            };
        }

        // Validate count parameter
        if (count < 1) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count must be at least 1'
                }]
            };
        }

        const imap = await this.createImapConnection();

        return new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err, box) => {
                if (err) {
                    imap.end();
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                // Build search criteria
                const criteria = [];

                // Text search (subject or from)
                if (query && query.trim().length > 0) {
                    criteria.push([
                        'OR',
                        ['HEADER', 'SUBJECT', query],
                        ['HEADER', 'FROM', query]
                    ]);
                }

                // Sender filter
                if (sender && sender.trim().length > 0) {
                    criteria.push(['HEADER', 'FROM', sender]);
                }

                // Date range filters
                if (dateFrom) {
                    try {
                        const fromDate = new Date(dateFrom);
                        if (!isNaN(fromDate.getTime())) {
                            criteria.push(['SINCE', fromDate]);
                        }
                    } catch (e) {
                        imap.end();
                        reject(new Error(`Invalid dateFrom format: ${dateFrom}. Use ISO 8601 format.`));
                        return;
                    }
                }

                if (dateTo) {
                    try {
                        const toDate = new Date(dateTo);
                        if (!isNaN(toDate.getTime())) {
                            criteria.push(['BEFORE', toDate]);
                        }
                    } catch (e) {
                        imap.end();
                        reject(new Error(`Invalid dateTo format: ${dateTo}. Use ISO 8601 format.`));
                        return;
                    }
                }

                // Unread only filter
                if (unreadOnly) {
                    criteria.push('UNSEEN');
                }

                // If no criteria, search all
                if (criteria.length === 0) {
                    criteria.push('ALL');
                }

                // CRITICAL: imap.search() returns UIDs by default (NOT sequence numbers)
                imap.search(criteria, (err, results) => {
                    if (err) {
                        imap.end();
                        reject(err);
                        return;
                    }

                    if (!results || results.length === 0) {
                        imap.end();
                        resolve({
                            content: [{
                                type: 'text',
                                text: JSON.stringify({
                                    emails: [],
                                    totalMatches: 0,
                                    query: query,
                                    filters: options,
                                    folder: folder
                                }, null, 2)
                            }]
                        });
                        return;
                    }

                    // Get the most recent results (UIDs are already sorted)
                    const limitedResults = results.slice(-count);

                    // Fetch details for these UIDs
                    const fetch = imap.fetch(limitedResults, {
                        bodies: 'HEADER.FIELDS (FROM TO SUBJECT DATE)',
                        struct: true,
                        size: true  // without this, attrs.size is undefined and size reports 0
                    });

                    const emails = [];

                    fetch.on('message', (msg, seqno) => {
                        let header = '';
                        let attrs = null;

                        msg.on('body', (stream, info) => {
                            stream.on('data', (chunk) => {
                                header += chunk.toString('ascii');
                            });
                        });

                        msg.once('attributes', (attributes) => {
                            attrs = attributes;
                        });

                        msg.once('end', () => {
                            const parsed = Imap.parseHeader(header);
                            emails.push({
                                uid: attrs.uid,
                                sequenceNumber: seqno,
                                from: parsed.from?.[0] || 'Unknown',
                                subject: parsed.subject?.[0] || 'No Subject',
                                date: parsed.date?.[0] || 'Unknown Date',
                                size: attrs.size || 0,
                                flags: attrs.flags || [],
                                hasAttachments: this.hasAttachments(attrs.struct)
                            });
                        });
                    });

                    fetch.once('error', (err) => {
                        imap.end();
                        reject(err);
                    });

                    fetch.once('end', () => {
                        imap.end();

                        // Sort by UID (newest first typically)
                        emails.sort((a, b) => b.uid - a.uid);

                        resolve({
                            content: [{
                                type: 'text',
                                text: JSON.stringify({
                                    emails: emails,
                                    totalMatches: results.length,
                                    returned: emails.length,
                                    query: query,
                                    filters: options,
                                    folder: folder
                                }, null, 2)
                            }]
                        });
                    });
                });
            });
        });
    }

    /**
     * Validate sequence numbers array for all email operations
     * @returns {string|null} Error message if invalid, null if valid
     */
    validateSequenceNumbers(sequenceNumbers) {
        if (!sequenceNumbers) {
            return 'sequenceNumbers is required';
        }

        if (!Array.isArray(sequenceNumbers)) {
            return 'sequenceNumbers must be an array';
        }

        if (sequenceNumbers.length === 0) {
            return 'sequenceNumbers cannot be empty';
        }

        const invalidValues = sequenceNumbers.filter(n => n === undefined || n === null || typeof n !== 'number');
        if (invalidValues.length > 0) {
            return 'sequenceNumbers contains invalid values (must be numbers)';
        }

        return null;
    }

    /**
     * Helper method for batch email modification operations using UIDs
     */
    async modifyEmails(uids, operation, operationName, folder = 'INBOX') {
        // Validate input
        const validationError = this.validateUIDs(uids);
        if (validationError) {
            return {
                content: [{
                    type: 'text',
                    text: `Error: ${validationError}`
                }]
            };
        }

        const imap = await this.createImapConnection();

        return new Promise((resolve, reject) => {
            imap.openBox(folder, false, (err, box) => {  // false = read-write mode
                if (err) {
                    imap.end();
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const successfulUIDs = [];
                const failedUIDs = [];
                let processedCount = 0;

                // Process each UID individually to ensure all are processed
                const processNextUID = () => {
                    if (processedCount >= uids.length) {
                        // All UIDs processed
                        imap.end();

                        if (failedUIDs.length === uids.length) {
                            // All failed
                            reject(new Error(`Failed to ${operationName} ${failedUIDs.length} email(s). UIDs may not exist: ${failedUIDs.join(', ')}`));
                        } else if (successfulUIDs.length > 0) {
                            // At least some succeeded
                            const message = failedUIDs.length > 0
                                ? `Successfully ${operationName} ${successfulUIDs.length} of ${uids.length} email(s). ` +
                                  `Successful: ${successfulUIDs.join(', ')}. Failed: ${failedUIDs.join(', ')}`
                                : `Successfully ${operationName} ${successfulUIDs.length} email(s) with UIDs: ${successfulUIDs.join(', ')}`;

                            resolve({
                                content: [{
                                    type: 'text',
                                    text: message
                                }]
                            });
                        } else {
                            reject(new Error(`Failed to ${operationName} any emails`));
                        }
                        return;
                    }

                    const uid = uids[processedCount];
                    processedCount++;

                    // Execute the UID-based operation for this single UID
                    operation(imap, uid.toString(), (err) => {
                        if (err) {
                            console.error(`[UID ${uid}] Failed to ${operationName}:`, err.message);
                            failedUIDs.push(uid);
                        } else {
                            successfulUIDs.push(uid);
                        }

                        // Continue to next UID (don't stop on errors)
                        processNextUID();
                    });
                };

                // Start processing
                processNextUID();
            });
        });
    }

    /**
     * Helper method for reading multiple emails using UIDs
     */
    async readEmails(uids, folder = 'INBOX') {
        // Validate input
        const validationError = this.validateUIDs(uids);
        if (validationError) {
            return {
                content: [{
                    type: 'text',
                    text: `Error: ${validationError}`
                }]
            };
        }

        const imap = await this.createImapConnection();

        return new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err, box) => {  // true = read-only mode
                if (err) {
                    imap.end();
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const source = uids.join(',');

                // CRITICAL: Use imap.fetch() (NOT imap.seq.fetch) for UID-based fetch
                const fetch = imap.fetch(source, {
                    bodies: '',
                    struct: true,
                    size: true
                });

                // One promise per message. mailparser is asynchronous and finishes
                // after the IMAP fetch itself has ended, so the response has to wait
                // for these promises. Reading a shared array in fetch 'end' returned
                // an empty result whenever parsing had not finished yet.
                const pending = [];
                const foundUIDs = new Set();

                fetch.on('message', (msg, seqno) => {
                    let attrs = null;
                    let parsing = null;

                    msg.on('body', (stream) => {
                        // Give mailparser the raw byte stream. Decoding it to an
                        // 'ascii' string first corrupts non-ASCII bytes in 8-bit bodies.
                        parsing = simpleParser(stream);
                        parsing.catch(() => {});  // handled where it is awaited below
                    });

                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                        foundUIDs.add(attributes.uid);
                    });

                    pending.push(new Promise((resolveMessage) => {
                        msg.once('end', async () => {
                            const base = {
                                uid: attrs?.uid,
                                sequenceNumber: seqno,  // Still include for reference
                                size: attrs?.size || 0,
                                flags: attrs?.flags || []
                            };

                            try {
                                if (!parsing) {
                                    throw new Error('the server returned no message body');
                                }
                                const parsed = await parsing;

                                // Real attachments only (skip inline images in HTML mail)
                                const attachments = (parsed.attachments || [])
                                    .filter(a => !a.related)
                                    .map(a => ({
                                        filename: a.filename || '(unnamed)',
                                        contentType: a.contentType || 'application/octet-stream',
                                        size: a.size || 0
                                    }));

                                resolveMessage({
                                    ...base,
                                    from: parsed.from?.text || 'Unknown',
                                    to: parsed.to?.text || 'Unknown',
                                    replyTo: parsed.replyTo?.text || null,
                                    subject: parsed.subject || 'No Subject',
                                    date: parsed.date || 'Unknown Date',
                                    hasAttachments: attachments.length > 0 || this.hasAttachments(attrs?.struct),
                                    attachments,
                                    content: parsed.text || parsed.html || 'No content available'
                                });
                            } catch (err) {
                                // Report the failure in the tool result instead of
                                // silently dropping the message.
                                console.error(`[IMAP] Error parsing email UID ${base.uid}:`, err);
                                resolveMessage({ ...base, error: err?.message || String(err) });
                            }
                        });
                    }));
                });

                fetch.once('error', (err) => {
                    imap.end();
                    reject(err);
                });

                fetch.once('end', async () => {
                    imap.end();

                    // Check for missing UIDs
                    const missingUIDs = uids.filter(uid => !foundUIDs.has(uid));
                    if (missingUIDs.length > 0) {
                        reject(new Error(
                            `UIDs not found: ${missingUIDs.join(', ')}. ` +
                            `Found ${foundUIDs.size} of ${uids.length} requested emails. ` +
                            `Missing UIDs may have been deleted or moved to another folder.`
                        ));
                        return;
                    }

                    try {
                        // Wait until every fetched message has been parsed
                        const emails = await Promise.all(pending);

                        // Sort by UID for consistent output
                        emails.sort((a, b) => a.uid - b.uid);

                        const formatSize = (bytes) => bytes >= 1024 * 1024
                            ? `${(bytes / (1024 * 1024)).toFixed(1)} MB`
                            : bytes >= 1024 ? `${Math.round(bytes / 1024)} KB` : `${bytes} bytes`;

                        // Format output
                        const emailContent = emails.map(email => {
                            const header = `📧 Email UID: ${email.uid} (Seq #${email.sequenceNumber})\n\n`;

                            if (email.error) {
                                return header +
                                    `Error: this message was fetched but could not be parsed: ${email.error}`;
                            }

                            const attachmentList = email.attachments.length > 0
                                ? `Attachments: ${email.attachments
                                    .map(a => `${a.filename} (${a.contentType}, ${formatSize(a.size)})`)
                                    .join('; ')}\n`
                                : '';

                            return header +
                                `From: ${email.from}\n` +
                                `To: ${email.to}\n` +
                                (email.replyTo ? `Reply-To: ${email.replyTo}\n` : '') +
                                `Subject: ${email.subject}\n` +
                                `Date: ${email.date}\n` +
                                `Size: ${email.size} bytes\n` +
                                `Flags: ${email.flags.join(', ') || 'None'}\n` +
                                `Has Attachments: ${email.hasAttachments ? 'Yes' : 'No'}\n` +
                                attachmentList +
                                `\n--- Content ---\n` +
                                `${email.content}`;
                        }).join('\n\n' + '='.repeat(80) + '\n\n');

                        resolve({
                            content: [{
                                type: 'text',
                                text: emailContent
                            }]
                        });
                    } catch (err) {
                        reject(err);
                    }
                });
            });
        });
    }

    /**
     * Mark emails as read
     */
    async markAsRead(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.addFlags(source, '\\Seen', callback),  // NO .seq
            'marked as read',
            folder
        );
    }

    /**
     * Mark emails as unread
     */
    async markAsUnread(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.delFlags(source, '\\Seen', callback),  // NO .seq
            'marked as unread',
            folder
        );
    }

    /**
     * Flag emails as important/starred
     */
    async flagEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.addFlags(source, '\\Flagged', callback),  // NO .seq
            'flagged',
            folder
        );
    }

    /**
     * Remove flag/star from emails
     */
    async unflagEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.delFlags(source, '\\Flagged', callback),  // NO .seq
            'unflagged',
            folder
        );
    }

    /**
     * Delete emails (move to Trash)
     */
    async deleteEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.move(source, 'Trash', callback),  // NO .seq
            'moved to Trash',
            folder
        );
    }

    /**
     * Archive emails
     */
    async archiveEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.move(source, 'Archive', callback),  // NO .seq
            'archived',
            folder
        );
    }

    /**
     * Move emails to a specific folder
     */
    async moveEmails(uids, folderName, sourceFolder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.move(source, folderName, callback),  // NO .seq
            `moved to ${folderName}`,
            sourceFolder
        );
    }

    /**
     * Helper: Detect if email has attachments from BODYSTRUCTURE
     */
    hasAttachments(struct) {
        if (!struct || !Array.isArray(struct)) return false;

        // Recursive check for attachment disposition
        const checkPart = (part) => {
            if (!part) return false;

            // Check if this part is an attachment
            if (part.disposition && part.disposition.type === 'attachment') {
                return true;
            }

            // Recursively check sub-parts
            if (Array.isArray(part)) {
                return part.some(p => checkPart(p));
            }

            return false;
        };

        return checkPart(struct);
    }

    /**
     * Helper: Flatten nested folder structure for list_folders
     */
    flattenFolders(boxes, parent = null) {
        const result = [];

        for (const [name, box] of Object.entries(boxes)) {
            const fullName = parent ? `${parent}/${name}` : name;

            // Skip NOSELECT folders (can't select them)
            const isNoSelect = box.attribs && box.attribs.includes('\\Noselect');

            result.push({
                name: fullName,
                delimiter: box.delimiter || '/',
                flags: box.attribs || [],
                selectable: !isNoSelect
            });

            // Recursively process children
            if (box.children) {
                result.push(...this.flattenFolders(box.children, fullName));
            }
        }

        return result;
    }

    /**
     * Helper: Validate UIDs array
     */
    validateUIDs(uids) {
        if (!uids) {
            return 'uids is required';
        }

        if (!Array.isArray(uids)) {
            return 'uids must be an array';
        }

        if (uids.length === 0) {
            return 'uids cannot be empty';
        }

        const invalidValues = uids.filter(n =>
            n === undefined ||
            n === null ||
            typeof n !== 'number' ||
            n <= 0 ||
            !Number.isInteger(n)
        );

        if (invalidValues.length > 0) {
            return 'uids contains invalid values (must be positive integers)';
        }

        return null;
    }

    /**
     * List all available IMAP folders
     */
    async listFolders() {
        const imap = await this.createImapConnection();

        return new Promise((resolve, reject) => {
            imap.getBoxes((err, boxes) => {
                imap.end();

                if (err) {
                    reject(new Error(`Failed to retrieve folders: ${err.message}`));
                    return;
                }

                const folders = this.flattenFolders(boxes);

                resolve({
                    content: [{
                        type: 'text',
                        text: JSON.stringify({
                            folders: folders,
                            count: folders.length
                        }, null, 2)
                    }]
                });
            });
        });
    }

    /**
     * Helper: Parse and validate a list of email addresses for a draft.
     * Accepts an array (or a comma-separated string) of "user@example.com"
     * or "Name <user@example.com>" entries.
     * Returns { addresses: [{ name, address }], invalid: [original strings] }.
     */
    parseAddressList(value) {
        const addresses = [];
        const invalid = [];

        if (value === undefined || value === null || value === '') {
            return { addresses, invalid };
        }

        const entries = Array.isArray(value) ? value : String(value).split(',');
        const addressPattern = /^[^\s@<>()",;:]+@[^\s@<>()",;:]+\.[^\s@<>()",;:]+$/;

        for (const entry of entries) {
            if (typeof entry !== 'string') {
                invalid.push(String(entry));
                continue;
            }

            const raw = entry.trim();
            if (!raw) continue;

            // Line breaks in an address could be used to inject extra headers
            if (/[\r\n]/.test(raw)) {
                invalid.push(raw.replace(/[\r\n]+/g, ' '));
                continue;
            }

            const named = raw.match(/^(.*)<([^<>]+)>$/);
            const address = (named ? named[2] : raw).trim();
            const name = named ? named[1].trim().replace(/^"(.*)"$/, '$1').trim() : '';

            if (!addressPattern.test(address)) {
                invalid.push(raw);
                continue;
            }

            addresses.push({ name, address });
        }

        return { addresses, invalid };
    }

    /**
     * Helper: Fetch and fully parse one email by UID on an open connection.
     * Opens the folder read-only, so the message is not marked as read.
     */
    fetchParsedEmail(imap, uid, folder = 'INBOX') {
        return new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err) => {
                if (err) {
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const fetch = imap.fetch([uid], { bodies: '' });
                let parsing = null;

                fetch.on('message', (msg) => {
                    msg.on('body', (stream) => {
                        parsing = simpleParser(stream);
                        parsing.catch(() => {});  // handled where it is awaited below
                    });
                });

                fetch.once('error', (fetchErr) => reject(fetchErr));

                fetch.once('end', async () => {
                    if (!parsing) {
                        reject(new Error(
                            `UID ${uid} not found in folder "${folder}". ` +
                            `It may have been deleted or moved to another folder.`
                        ));
                        return;
                    }

                    try {
                        resolve(await parsing);
                    } catch (parseErr) {
                        reject(new Error(`Could not parse email UID ${uid}: ${parseErr.message}`));
                    }
                });
            });
        });
    }

    /**
     * Helper: Find a special-use folder (Drafts, Sent). Prefers the folder
     * carrying the IMAP special-use flag (Yahoo names them "Draft" and "Sent"),
     * then falls back to matching the folder name.
     */
    findSpecialFolder(imap, specialUseFlag, namePattern, label) {
        return new Promise((resolve, reject) => {
            imap.getBoxes((err, boxes) => {
                if (err) {
                    reject(new Error(`Failed to retrieve folders: ${err.message}`));
                    return;
                }

                const folders = this.flattenFolders(boxes).filter(f => f.selectable);
                const bySpecialUse = folders.find(f =>
                    f.flags.some(flag => String(flag).toLowerCase() === specialUseFlag.toLowerCase())
                );
                const byName = folders.find(f => namePattern.test(f.name));
                const found = bySpecialUse || byName;

                if (!found) {
                    reject(new Error(`Could not find a ${label} folder in this account. Use list_folders to see available folders.`));
                    return;
                }

                resolve(found.name);
            });
        });
    }

    findDraftsFolder(imap) {
        return this.findSpecialFolder(imap, '\\Drafts', /^drafts?$/i, 'Drafts');
    }

    findSentFolder(imap) {
        return this.findSpecialFolder(imap, '\\Sent', /^sent( (items|mail|messages))?$/i, 'Sent');
    }

    /**
     * Helper: Append a raw RFC 822 message to a folder. Resolves with the new
     * UID when the server reports one, otherwise null.
     */
    appendMessage(imap, raw, mailbox, flags) {
        // No `date` option: node-imap formats it wrongly outside UTC, and the
        // server stamps the current time anyway.
        return new Promise((resolve, reject) => {
            imap.append(raw, { mailbox, flags }, (err, newUid) => {
                if (err) {
                    reject(new Error(`Failed to save message to "${mailbox}": ${err.message}`));
                    return;
                }
                resolve(typeof newUid === 'number' ? newUid : null);
            });
        });
    }

    /**
     * Helper: Validate the arguments shared by create_draft and send_email.
     * Returns { error } when something is wrong, otherwise the cleaned-up input.
     */
    validateOutgoingArgs(args = {}) {
        const body = typeof args.body === 'string' ? args.body : '';
        if (!body.trim()) {
            return { error: 'body is required' };
        }
        if (body.length > 500000) {
            return { error: 'body is too long (max 500,000 characters)' };
        }

        const to = this.parseAddressList(args.to);
        const cc = this.parseAddressList(args.cc);
        const bcc = this.parseAddressList(args.bcc);
        const invalid = [...to.invalid, ...cc.invalid, ...bcc.invalid];
        if (invalid.length > 0) {
            return { error: `invalid email address(es): ${invalid.join(', ')}` };
        }

        const isReply = args.replyToUid !== undefined && args.replyToUid !== null;
        if (isReply && this.validateUIDs([args.replyToUid])) {
            return { error: 'replyToUid must be a positive integer UID' };
        }

        // A subject is a single header line; collapse any line breaks
        const subject = typeof args.subject === 'string'
            ? args.subject.replace(/[\r\n]+/g, ' ').trim()
            : '';
        if (subject.length > 900) {
            return { error: 'subject is too long (max 900 characters)' };
        }

        if (!isReply && to.addresses.length === 0) {
            return { error: 'to is required unless replyToUid is set' };
        }
        if (!isReply && !subject) {
            return { error: 'subject is required unless replyToUid is set' };
        }

        return {
            body,
            to: to.addresses,
            cc: cc.addresses,
            bcc: bcc.addresses,
            subject,
            isReply,
            replyToUid: isReply ? args.replyToUid : null,
            replyFolder: args.replyFolder || 'INBOX',
            includeOriginal: args.includeOriginal !== false
        };
    }

    /**
     * Helper: Turn validated input into the final message fields. For a reply
     * this reads the original email (read-only) to fill in the recipient,
     * subject, threading headers and quoted text; `imap` is only used then.
     * Returns { error } or { to, cc, bcc, subject, text, inReplyTo, references }.
     */
    async resolveOutgoingMessage(imap, input) {
        let recipients = input.to;
        let subject = input.subject;
        let text = input.body;
        let inReplyTo;
        let references;

        if (input.isReply) {
            const original = await this.fetchParsedEmail(imap, input.replyToUid, input.replyFolder);

            // Reply goes to Reply-To when the sender set one, otherwise to From
            if (recipients.length === 0) {
                const source = original.replyTo?.value?.length
                    ? original.replyTo.value
                    : (original.from?.value || []);
                recipients = source
                    .filter(a => a && a.address)
                    .map(a => ({ name: a.name || '', address: a.address }));
            }
            if (recipients.length === 0) {
                return { error: `could not work out who to reply to for UID ${input.replyToUid}; pass "to" explicitly` };
            }

            if (!subject) {
                const originalSubject = (original.subject || '').replace(/[\r\n]+/g, ' ').trim();
                subject = /^re:/i.test(originalSubject) ? originalSubject : `Re: ${originalSubject}`.trim();
            }

            // Threading headers so the reply joins the original conversation
            if (original.messageId) {
                inReplyTo = original.messageId;
                const previous = Array.isArray(original.references)
                    ? original.references
                    : (original.references ? [original.references] : []);
                references = [...previous, original.messageId];
            }

            if (input.includeOriginal) {
                let originalText = (original.text || '').trim();
                if (originalText.length > 20000) {
                    originalText = originalText.slice(0, 20000) + '\n[...]';
                }
                if (originalText) {
                    const when = original.date instanceof Date ? original.date.toUTCString() : 'an earlier date';
                    const who = original.from?.text || 'the sender';
                    const quoted = originalText.split(/\r?\n/).map(line => `> ${line}`).join('\n');
                    text = `${input.body.replace(/\s+$/, '')}\n\nOn ${when}, ${who} wrote:\n${quoted}\n`;
                }
            }
        }

        return { to: recipients, cc: input.cc, bcc: input.bcc, subject, text, inReplyTo, references };
    }

    /**
     * Helper: Format { name, address } entries for tool results.
     */
    formatAddresses(list) {
        return list.map(a => a.name ? `${a.name} <${a.address}>` : a.address);
    }

    /**
     * Save an email to the Drafts folder. Nothing is sent: the draft waits
     * there until a person opens it in Yahoo Mail and sends it.
     */
    async createDraft(args = {}) {
        const fail = (message) => ({
            content: [{ type: 'text', text: `Error: ${message}` }]
        });

        // Validate input before opening a connection
        const input = this.validateOutgoingArgs(args);
        if (input.error) {
            return fail(input.error);
        }

        const from = process.env.YAHOO_EMAIL;
        const imap = await this.createImapConnection();

        try {
            const message = await this.resolveOutgoingMessage(imap, input);
            if (message.error) {
                return fail(message.error);
            }

            const draftsFolder = await this.findDraftsFolder(imap);

            const mime = new MailComposer({ from, ...message }).compile();
            mime.keepBcc = true;  // a draft must keep its Bcc line
            const raw = await mime.build();

            const uid = await this.appendMessage(imap, raw, draftsFolder, ['\\Draft', '\\Seen']);

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        status: 'draft_saved',
                        sent: false,
                        folder: draftsFolder,
                        uid,
                        from,
                        to: this.formatAddresses(message.to),
                        cc: this.formatAddresses(message.cc),
                        bcc: this.formatAddresses(message.bcc),
                        subject: message.subject,
                        replyToUid: input.replyToUid,
                        bodyCharacters: message.text.length,
                        note: 'Saved as a draft only. Nothing was sent. Open Drafts in Yahoo Mail to review it, add any attachments, and send.'
                    }, null, 2)
                }]
            };
        } finally {
            imap.end();
        }
    }

    /**
     * Helper: SMTP server settings. Yahoo accepts submissions on 465
     * (implicit TLS) and 587 (STARTTLS) with the same app password as IMAP.
     */
    getSmtpSettings() {
        const port = Number.parseInt(process.env.YAHOO_SMTP_PORT ?? '', 10);
        return {
            host: process.env.YAHOO_SMTP_HOST || 'smtp.mail.yahoo.com',
            port: Number.isFinite(port) && port > 0 ? port : 465
        };
    }

    /**
     * Helper: Check whether this host can open a connection to the SMTP
     * server. It connects and hangs up: no login, no mail. Some hosts block
     * outbound ports 465 and 587, which makes send_email time out. The result
     * is kept for a minute, so repeated calls do not open new connections.
     */
    checkSmtpReachable() {
        const now = Date.now();
        if (this.smtpCheck && now - this.smtpCheck.at < 60000) {
            return this.smtpCheck.result;
        }

        const { host, port } = this.getSmtpSettings();
        const result = new Promise((resolve) => {
            const socket = net.connect({ host, port });
            const finish = (reachable, error) => {
                socket.destroy();
                resolve(error ? { host, port, reachable, error } : { host, port, reachable });
            };
            socket.setTimeout(5000);
            socket.once('connect', () => finish(true));
            socket.once('timeout', () => finish(false, 'connection timed out'));
            socket.once('error', (err) => finish(false, err.code || err.message));
        });

        this.smtpCheck = { at: now, result };
        return result;
    }

    /**
     * Helper: Create the SMTP transport used by send_email.
     */
    createSmtpTransport() {
        const { host, port } = this.getSmtpSettings();

        return nodemailer.createTransport({
            host,
            port,
            secure: port === 465,       // implicit TLS on 465
            requireTLS: port !== 465,   // otherwise STARTTLS is mandatory
            auth: {
                user: process.env.YAHOO_EMAIL,
                pass: process.env.YAHOO_APP_PASSWORD
            },
            connectionTimeout: 15000,
            greetingTimeout: 15000,
            socketTimeout: 30000,
            // Message fields are plain strings; never let them pull in files or URLs
            disableFileAccess: true,
            disableUrlAccess: true
        });
    }

    /**
     * Helper: Explain an SMTP failure in terms the caller can act on, and say
     * whether the message can have gone out.
     */
    describeSmtpError(err) {
        const { host, port } = this.getSmtpSettings();
        const code = err?.code || '';
        const detail = err?.message || String(err);
        const connectionCodes = ['ECONNECTION', 'ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH', 'EDNS', 'ENOTFOUND', 'ESOCKET', 'ETLS'];

        if (code === 'EAUTH') {
            return `Nothing was sent. Yahoo rejected the SMTP login (${detail}). Check YAHOO_EMAIL and YAHOO_APP_PASSWORD.`;
        }

        if (err?.command === 'CONN' || connectionCodes.includes(code)) {
            return `Nothing was sent. Could not connect to ${host}:${port} (${detail}). ` +
                `Render free web services block outbound SMTP ports 25, 465 and 587; ` +
                `if this server runs on one, sending needs a paid instance type.`;
        }

        if (code === 'EENVELOPE') {
            return `Nothing was sent. The mail server rejected the sender or recipients (${detail}).`;
        }

        return `Sending failed (${detail}). Check the Sent folder before retrying, because the message may have gone out.`;
    }

    /**
     * Helper: Save a copy of a sent message to the Sent folder. Only used when
     * YAHOO_SAVE_SENT_COPY=true; a failure here never undoes or hides the send.
     */
    async saveSentCopy(mailOptions) {
        try {
            const mime = new MailComposer(mailOptions).compile();
            mime.keepBcc = true;
            const raw = await mime.build();

            const imap = await this.createImapConnection();
            try {
                const folder = await this.findSentFolder(imap);
                await this.appendMessage(imap, raw, folder, ['\\Seen']);
                return { saved: true, folder };
            } finally {
                imap.end();
            }
        } catch (err) {
            console.error('[SMTP] Message was sent, but saving a copy to Sent failed:', err);
            return { saved: false, error: err?.message || String(err) };
        }
    }

    /**
     * Send an email through Yahoo's SMTP server, authenticated with the same
     * app password as IMAP. Sending is immediate and cannot be undone.
     */
    async sendEmail(args = {}) {
        const fail = (message) => ({
            content: [{ type: 'text', text: `Error: ${message}` }]
        });

        // Validate input before opening any connection
        const input = this.validateOutgoingArgs(args);
        if (input.error) {
            return fail(input.error);
        }

        const from = process.env.YAHOO_EMAIL;
        if (!from || !process.env.YAHOO_APP_PASSWORD) {
            return fail('YAHOO_EMAIL or YAHOO_APP_PASSWORD environment variables are not set');
        }

        // Only a reply needs the mailbox, to read the email being answered
        let message;
        if (input.isReply) {
            const imap = await this.createImapConnection();
            try {
                message = await this.resolveOutgoingMessage(imap, input);
            } finally {
                imap.end();
            }
        } else {
            message = await this.resolveOutgoingMessage(null, input);
        }
        if (message.error) {
            return fail(message.error);
        }

        const recipientCount = message.to.length + message.cc.length + message.bcc.length;
        if (recipientCount > MAX_SEND_RECIPIENTS) {
            return fail(`too many recipients (${recipientCount}); the limit is ${MAX_SEND_RECIPIENTS} per message`);
        }

        const mailOptions = {
            from,
            ...message,
            messageId: `<${crypto.randomUUID()}@${from.split('@')[1] || 'yahoo.com'}>`,
            date: new Date()
        };

        const transport = this.createSmtpTransport();
        let info;
        try {
            info = await transport.sendMail(mailOptions);
        } catch (err) {
            console.error('[SMTP] Send failed:', err?.code || '', err?.message || err);
            return fail(this.describeSmtpError(err));
        } finally {
            transport.close();
        }

        console.error(`[SMTP] Sent ${mailOptions.messageId} to ${recipientCount} recipient(s)`);

        const sentCopy = process.env.YAHOO_SAVE_SENT_COPY === 'true'
            ? await this.saveSentCopy(mailOptions)
            : null;

        return {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    status: 'sent',
                    sent: true,
                    messageId: info?.messageId || mailOptions.messageId,
                    from,
                    to: this.formatAddresses(message.to),
                    cc: this.formatAddresses(message.cc),
                    bcc: this.formatAddresses(message.bcc),
                    subject: message.subject,
                    replyToUid: input.replyToUid,
                    accepted: info?.accepted || [],
                    rejected: info?.rejected || [],
                    serverResponse: info?.response || null,
                    sentCopy: sentCopy || 'not requested (Yahoo normally files sent mail in Sent itself; set YAHOO_SAVE_SENT_COPY=true if it does not)'
                }, null, 2)
            }]
        };
    }

    setupErrorHandling() {
        this.server.onerror = (error) => {
            console.error('[MCP Error]', error);
        };

        process.on('SIGINT', async () => {
            await this.server.close();
            process.exit(0);
        });
    }

    async run() {
        // Check if we should use SSE (HTTP) or stdio transport
        const transportMode = process.env.TRANSPORT_MODE || 'stdio';

        if (transportMode === 'sse') {
            await this.runSSE();
        } else {
            await this.runStdio();
        }
    }

    async runStdio() {
        const transport = new StdioServerTransport();
        await this.server.connect(transport);
        console.error('Yahoo Mail MCP server running on stdio');
    }

    async runSSE() {
        const app = express();
        const port = process.env.PORT || 3000;

        // Log startup configuration
        console.error('[Server] Starting in SSE mode');
        console.error('[Server] Port:', port);
        console.error('[Server] Node version:', process.version);
        console.error('[Server] Environment:', process.env.NODE_ENV || 'development');
        console.error('[Server] Email configured:', !!process.env.YAHOO_EMAIL);
        console.error('[Server] Password configured:', !!process.env.YAHOO_APP_PASSWORD);

        // Enable CORS for Claude.ai and remote MCP connections
        app.use(cors({
            origin: true,  // Allow all origins (Render's proxy may modify origin headers)
            credentials: true,
            methods: ['GET', 'POST', 'OPTIONS'],
            allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With', 'MCP-Protocol-Version'],
            exposedHeaders: ['Content-Type'],
            maxAge: 86400  // Cache preflight for 24 hours
        }));

        // Parse request bodies for different content types
        // Skip /mcp/message which needs raw body for SSE
        app.use((req, res, next) => {
            if (req.path === '/mcp/message') {
                return next();
            }

            // OAuth token endpoint needs both JSON and URL-encoded support
            if (req.path === '/oauth/token') {
                // Parse both JSON and URL-encoded bodies
                express.json()(req, res, (err) => {
                    if (err) return next(err);
                    express.urlencoded({ extended: true })(req, res, next);
                });
            } else {
                // All other endpoints just need JSON
                express.json()(req, res, next);
            }
        });

        // Request logging middleware
        app.use((req, res, next) => {
            console.error(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
            next();
        });

        // Authentication middleware for MCP endpoints
        const authenticateMCP = (req, res, next) => {
            // Skip auth for health check, OAuth endpoints, and discovery endpoints
            if (req.path === '/health' ||
                req.path === '/' ||
                req.path.startsWith('/.well-known/') ||
                req.path === '/register' ||
                req.path.startsWith('/oauth/')) {
                return next();
            }

            // Check if OAuth is configured
            const oauthConfigured = process.env.OAUTH_CLIENT_ID && process.env.OAUTH_CLIENT_SECRET;

            if (!oauthConfigured) {
                console.error('[Auth] WARNING: OAuth not configured - server is UNSECURED!');
                console.error('[Auth] Set OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET to secure your server');
                return next();
            }

            // On the Streamable HTTP endpoint, tell the client where the OAuth
            // metadata for this resource lives (MCP authorization spec).
            if (req.path === '/mcp') {
                res.set('WWW-Authenticate',
                    `Bearer resource_metadata="https://${req.get('host')}/.well-known/oauth-protected-resource/mcp"`);
            }

            // Validate OAuth Bearer token
            const authHeader = req.headers.authorization;
            if (!authHeader || !authHeader.startsWith('Bearer ')) {
                console.error('[Auth] Missing or invalid Authorization header');
                return res.status(401).json({
                    error: 'unauthorized',
                    error_description: 'Bearer token required'
                });
            }

            const token = authHeader.substring(7); // Remove 'Bearer ' prefix

            // Validate token (signature, type and expiry - no server-side state)
            if (!this.verifyToken(token, 'access')) {
                console.error('[Auth] Invalid or expired access token');
                return res.status(401).json({
                    error: 'invalid_token',
                    error_description: 'The access token is invalid or has expired'
                });
            }

            console.error('[Auth] OAuth authentication successful');
            res.removeHeader('WWW-Authenticate');
            next();
        };

        // Apply authentication to all MCP endpoints
        app.use(authenticateMCP);

        // Helper function to generate OAuth metadata
        const getOAuthMetadata = (req) => {
            const baseUrl = `https://${req.get('host')}`;
            return {
                issuer: baseUrl,
                authorization_endpoint: `${baseUrl}/oauth/authorize`,
                token_endpoint: `${baseUrl}/oauth/token`,
                grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
                response_types_supported: ['code'],
                token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
                code_challenge_methods_supported: ['S256'],
                scopes_supported: ['mcp']
            };
        };

        // Helper function to generate protected resource metadata
        const getProtectedResourceMetadata = (req, resourcePath = '') => {
            const baseUrl = `https://${req.get('host')}`;
            return {
                resource: resourcePath ? `${baseUrl}${resourcePath}` : baseUrl,
                authorization_servers: [baseUrl],
                scopes_supported: ['mcp']
            };
        };

        // OpenID Configuration (superset of OAuth authorization server metadata)
        app.get('/.well-known/openid-configuration', (req, res) => {
            console.error('[OAuth] OpenID configuration requested');
            res.json(getOAuthMetadata(req));
        });

        // OAuth 2.0 Authorization Server Metadata (RFC 8414)
        app.get('/.well-known/oauth-authorization-server', (req, res) => {
            console.error('[OAuth] Authorization server metadata requested');
            res.json(getOAuthMetadata(req));
        });

        app.get('/.well-known/oauth-authorization-server/mcp/sse', (req, res) => {
            console.error('[OAuth] Authorization server metadata for /mcp/sse requested');
            res.json(getOAuthMetadata(req));
        });

        app.get('/.well-known/oauth-authorization-server/mcp', (req, res) => {
            console.error('[OAuth] Authorization server metadata for /mcp requested');
            res.json(getOAuthMetadata(req));
        });

        // OAuth Protected Resource Metadata
        app.get('/.well-known/oauth-protected-resource', (req, res) => {
            console.error('[OAuth] Protected resource metadata requested');
            res.json(getProtectedResourceMetadata(req));
        });

        app.get('/.well-known/oauth-protected-resource/mcp/sse', (req, res) => {
            console.error('[OAuth] Protected resource metadata for /mcp/sse requested');
            res.json(getProtectedResourceMetadata(req, '/mcp/sse'));
        });

        app.get('/.well-known/oauth-protected-resource/mcp', (req, res) => {
            console.error('[OAuth] Protected resource metadata for /mcp requested');
            res.json(getProtectedResourceMetadata(req, '/mcp'));
        });

        // OAuth Authorization Endpoint (Authorization Code Flow)
        app.get('/oauth/authorize', (req, res) => {
            console.error('[OAuth] Authorization request received');
            console.error('[OAuth] Query params:', JSON.stringify(req.query).substring(0, 200));

            const clientId = process.env.OAUTH_CLIENT_ID;
            const {
                response_type,
                client_id,
                redirect_uri,
                state,
                code_challenge,
                code_challenge_method,
                scope
            } = req.query;

            // Validate client_id
            if (client_id !== clientId) {
                console.error('[OAuth] Invalid client_id in authorize request');
                return res.status(400).send('Invalid client_id');
            }

            // Validate response_type
            if (response_type !== 'code') {
                console.error('[OAuth] Unsupported response_type:', response_type);
                return res.status(400).send('Unsupported response_type');
            }

            // Validate redirect_uri (must be Claude's callback)
            if (!redirect_uri || (!redirect_uri.includes('claude.ai') && !redirect_uri.includes('claude.com') && !redirect_uri.includes('localhost'))) {
                console.error('[OAuth] Invalid redirect_uri:', redirect_uri);
                return res.status(400).send('Invalid redirect_uri');
            }

            // Generate authorization code
            const authCode = Buffer.from(`${client_id}:${Date.now()}:${Math.random()}`).toString('base64');

            // Store auth code with PKCE challenge (in-memory - use Redis/DB in production)
            if (!this.authCodes) this.authCodes = new Map();
            this.authCodes.set(authCode, {
                client_id,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                scope,
                created_at: Date.now()
            });

            console.error('[OAuth] Authorization code generated, redirecting to:', redirect_uri);

            // Redirect back to Claude with authorization code
            const redirectUrl = new URL(redirect_uri);
            redirectUrl.searchParams.append('code', authCode);
            if (state) redirectUrl.searchParams.append('state', state);

            res.redirect(redirectUrl.toString());
        });

        // OAuth Token Endpoint (supports both Authorization Code and Client Credentials flows)
        app.post('/oauth/token', async (req, res) => {
            console.error('[OAuth] Token request - grant type:', req.body?.grant_type || 'unknown');

            const clientId = process.env.OAUTH_CLIENT_ID;
            const clientSecret = process.env.OAUTH_CLIENT_SECRET;

            if (!clientId || !clientSecret) {
                console.error('[OAuth] Server misconfigured - OAuth credentials not set');
                return res.status(500).json({
                    error: 'server_error',
                    error_description: 'OAuth not configured on server'
                });
            }

            // Extract credentials from Authorization header (Basic Auth) or request body
            let reqClientId, reqClientSecret;
            const authHeader = req.headers.authorization;

            if (authHeader && authHeader.startsWith('Basic ')) {
                const credentials = Buffer.from(authHeader.substring(6), 'base64').toString();
                [reqClientId, reqClientSecret] = credentials.split(':');
            } else {
                reqClientId = req.body?.client_id;
                reqClientSecret = req.body?.client_secret;
            }

            // Validate credentials
            if (reqClientId !== clientId || reqClientSecret !== clientSecret) {
                console.error('[OAuth] Authentication failed - invalid client credentials');
                return res.status(401).json({
                    error: 'invalid_client',
                    error_description: 'Invalid client credentials'
                });
            }

            const grantType = req.body?.grant_type;

            // Handle Authorization Code Grant (with PKCE)
            if (grantType === 'authorization_code') {
                const { code, redirect_uri, code_verifier } = req.body;

                console.error('[OAuth] Authorization code grant - validating code');

                // Validate authorization code
                if (!this.authCodes || !this.authCodes.has(code)) {
                    console.error('[OAuth] Invalid or expired authorization code');
                    return res.status(400).json({
                        error: 'invalid_grant',
                        error_description: 'Invalid or expired authorization code'
                    });
                }

                const authData = this.authCodes.get(code);

                // Validate PKCE code verifier
                if (authData.code_challenge) {
                    const crypto = await import('crypto');
                    const hash = crypto.createHash('sha256').update(code_verifier).digest('base64url');
                    if (hash !== authData.code_challenge) {
                        console.error('[OAuth] PKCE validation failed');
                        return res.status(400).json({
                            error: 'invalid_grant',
                            error_description: 'PKCE validation failed'
                        });
                    }
                }

                // Delete used auth code (one-time use)
                this.authCodes.delete(code);

                // Issue a signed access token plus a refresh token
                console.error('[OAuth] Access and refresh tokens issued from authorization code');

                return res.json(this.issueTokens(authData.scope || 'mcp', { withRefreshToken: true }));
            }

            // Handle Refresh Token Grant
            if (grantType === 'refresh_token') {
                const refreshPayload = this.verifyToken(req.body?.refresh_token, 'refresh');

                if (!refreshPayload) {
                    console.error('[OAuth] Invalid or expired refresh token');
                    return res.status(400).json({
                        error: 'invalid_grant',
                        error_description: 'Invalid or expired refresh token'
                    });
                }

                // Each refresh returns a new refresh token with a fresh
                // lifetime, so a connector that is used at least once per
                // refresh-token lifetime never has to sign in again.
                console.error('[OAuth] Access token refreshed');

                return res.json(this.issueTokens(refreshPayload.scope || 'mcp', { withRefreshToken: true }));
            }

            // Handle Client Credentials Grant
            if (grantType === 'client_credentials') {
                console.error('[OAuth] Access token generated via client credentials');

                return res.json(this.issueTokens('mcp'));
            }

            // Unsupported grant type
            console.error('[OAuth] Unsupported grant type:', grantType);
            res.status(400).json({
                error: 'unsupported_grant_type',
                error_description: 'Supported grant types: authorization_code, refresh_token, client_credentials'
            });
        });

        // Dynamic client registration endpoint (not supported)
        app.post('/register', (req, res) => {
            console.error('[OAuth] Client registration attempted - not supported');
            res.status(404).json({
                error: 'unsupported_operation',
                error_description: 'Dynamic client registration is not supported. Use static OAuth credentials.'
            });
        });

        // Health check endpoint (enhanced with environment info).
        // /health?smtp=1 also reports whether this host can reach the SMTP
        // server, which is what send_email needs.
        app.get('/health', async (req, res) => {
            const health = {
                status: 'ok',
                service: 'yahoo-mail-mcp',
                version: '3.0.0',
                timestamp: new Date().toISOString(),
                environment: {
                    nodeVersion: process.version,
                    platform: process.platform,
                    emailConfigured: !!process.env.YAHOO_EMAIL,
                    passwordConfigured: !!process.env.YAHOO_APP_PASSWORD,
                    transportMode: process.env.TRANSPORT_MODE || 'stdio'
                }
            };

            if (req.query.smtp === '1') {
                health.smtp = await this.checkSmtpReachable();
            }

            res.json(health);
        });

        // Streamable HTTP endpoint for MCP (stateless).
        // Each POST carries one JSON-RPC message and its reply comes back on
        // the same response, so no connection stays open between calls and no
        // session is kept in memory. That suits hosts that scale to zero or
        // bill for open connections, such as Google Cloud Run.
        app.post('/mcp', async (req, res) => {
            const mcpServer = this.createMcpServer();
            const transport = new StreamableHTTPServerTransport({
                sessionIdGenerator: undefined  // stateless: no session IDs
            });

            res.on('close', () => {
                transport.close().catch(() => {});
                mcpServer.close().catch(() => {});
            });

            try {
                await mcpServer.connect(transport);
                await transport.handleRequest(req, res, req.body);
            } catch (error) {
                console.error('[MCP] Error handling Streamable HTTP request:', error);
                if (!res.headersSent) {
                    res.status(500).json({
                        jsonrpc: '2.0',
                        error: { code: -32603, message: 'Internal server error' },
                        id: null
                    });
                }
            }
        });

        // Stateless mode has no server-initiated stream to open (GET) and no
        // session to end (DELETE).
        const mcpMethodNotAllowed = (req, res) => {
            res.status(405).set('Allow', 'POST').json({
                jsonrpc: '2.0',
                error: { code: -32000, message: 'Method not allowed.' },
                id: null
            });
        };
        app.get('/mcp', mcpMethodNotAllowed);
        app.delete('/mcp', mcpMethodNotAllowed);

        // SSE endpoint for MCP
        app.get('/mcp/sse', async (req, res) => {
            try {
                console.error('[SSE] New connection established from:', req.ip);
                console.error('[SSE] Origin:', req.headers.origin);
                console.error('[SSE] User-Agent:', req.headers['user-agent']);

                const transport = new SSEServerTransport('/mcp/message', res);

                // Get session ID from transport
                const sessionId = transport.sessionId;
                console.error('[SSE] Session ID:', sessionId);

                // Store the transport for message routing
                this.transports.set(sessionId, transport);

                // Clean up on disconnect
                transport.onclose = () => {
                    console.error('[SSE] Connection closed, cleaning up session:', sessionId);
                    this.transports.delete(sessionId);
                };

                await this.server.connect(transport);
                console.error('[SSE] MCP server connected to transport');
            } catch (error) {
                console.error('[SSE] Error connecting transport:', error);
                if (!res.headersSent) {
                    res.status(500).json({ error: error.message });
                }
            }
        });

        // Message endpoint for SSE
        app.post('/mcp/message', async (req, res) => {
            console.error('[SSE] Received message on /mcp/message');
            console.error('[SSE] Active transports:', this.transports.size);

            // Extract session ID from query or headers (body not parsed yet)
            const sessionId = req.query?.sessionId || req.headers['x-session-id'];
            console.error('[SSE] Session ID from request:', sessionId);

            if (sessionId && this.transports.has(sessionId)) {
                const transport = this.transports.get(sessionId);
                console.error('[SSE] Routing message to transport:', sessionId);
                // Let the transport handle the message
                transport.handlePostMessage(req, res);
            } else {
                // If no session ID or transport not found, try the first available transport
                // (for backwards compatibility with single-connection scenario)
                const firstTransport = Array.from(this.transports.values())[0];
                if (firstTransport) {
                    console.error('[SSE] No session ID, using first available transport');
                    firstTransport.handlePostMessage(req, res);
                } else {
                    console.error('[SSE] No active transport found');
                    res.status(404).json({ error: 'No active SSE connection found' });
                }
            }
        });

        // Error handling middleware
        app.use((err, req, res, next) => {
            console.error('[Express] Error:', err);
            res.status(500).json({
                error: 'Internal server error',
                message: err.message
            });
        });

        // Root endpoint
        app.get('/', (req, res) => {
            res.json({
                name: 'Yahoo Mail MCP Server',
                version: '3.0.0',
                description: 'MCP server for Yahoo Mail access via IMAP',
                endpoints: {
                    health: '/health',
                    mcp: '/mcp',
                    sse: '/mcp/sse',
                    message: '/mcp/message'
                },
                tools: [
                    'list_emails',
                    'read_email',
                    'search_emails',
                    'delete_emails',
                    'archive_emails',
                    'mark_as_read',
                    'mark_as_unread',
                    'flag_emails',
                    'unflag_emails',
                    'move_emails',
                    'list_folders',
                    'create_draft',
                    'send_email'
                ]
            });
        });

        app.listen(port, () => {
            console.error(`Yahoo Mail MCP server running on port ${port}`);
            console.error(`Streamable HTTP endpoint: http://localhost:${port}/mcp`);
            console.error(`SSE endpoint: http://localhost:${port}/mcp/sse`);
            console.error(`Health check: http://localhost:${port}/health`);
        });
    }
}

// Start the server
const server = new YahooMailMCPServer();
server.run().catch(console.error);