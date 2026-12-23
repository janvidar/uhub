/*
 * uhub - A tiny ADC p2p connection hub
 * Copyright (C) 2007-2026, Jan Vidar Krey
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

#ifndef HAVE_UHUB_ADC_CONSTANTS_H
#define HAVE_UHUB_ADC_CONSTANTS_H

#include <stdint.h>

#include "adc/adctypes.h"

typedef uint32_t fourcc_t;

/* Internal uhub limit */
#define MAX_ADC_CMD_LEN 4096

/* Cast through unsigned char -> uint32_t so high bytes (e.g. UTF-8 lead bytes
 * in adc_msg_parse) are not left-shifted as a negative signed char, which is
 * undefined behaviour. Results for ASCII literal call sites are unchanged. */
#define FOURCC(a, b, c, d)                                                     \
  (fourcc_t)(((uint32_t)(unsigned char)(a) << 24) |                            \
             ((uint32_t)(unsigned char)(b) << 16) |                            \
             ((uint32_t)(unsigned char)(c) << 8) |                             \
             (uint32_t)(unsigned char)(d))

/* default welcome protocol support message, as sent by this server.
 * Features whose support depends on a loaded plugin (e.g. ADUCMD, provided by
 * mod_ucmd) are appended at runtime, not listed here. */
#define ADC_PROTO_SUPPORT "ADBASE ADTIGR ADPING ADNATT"

#define ADC_EXT_BASE "BASE"
#define ADC_EXT_HBRI "HBRI"
#define ADC_EXT_PING "PING"
#define ADC_EXT_NATT "NATT"
#define ADC_EXT_TIGR "TIGR"
#define ADC_EXT_UCMD "UCMD" /* ADC-EXT 3.7 */
#define ADC_EXT_RTF0 "RTF0"
#define ADC_EXT_ADCS "ADCS" /* ADC-EXT: encrypted client-to-client connections */
#define ADC_EXT_ADC0 "ADC0" /* the same extension, as its draft named it */
#define ADC_EXT_HIS0 "HIS0" /* HIS0: chat history replay. Hub feature only, and
                               announced only to a client that offered it. */
#define ADC_EXT_BBS0 "BBS0" /* BBS0: bulletin boards. Hub feature only -- it is
                               never a flag in the INF "SU" field, since no
                               client ever sends a bulletin to another. */

/*
 * The two spellings of the encrypted client-to-client protocol, as they appear
 * in the protocol field of CTM/RCM/NAT/RNT and in the "PR" field of the STA
 * that refuses one.
 *
 * ADCS/1.0 is what ADC-EXT settled on; ADCS/0.10 is the version number the
 * extension carried while it was a draft, and the DC++ family still sends it.
 * They name the same TLS, but a client recognises the one it announced and no
 * other -- which is what the adcs_translate compatibility mode is about.
 */
#define ADC_PROTO_TLS "ADCS/1.0"
#define ADC_PROTO_TLS_DRAFT "ADCS/0.10"

/* Server sent commands */
#define ADC_CMD_ISID FOURCC('I', 'S', 'I', 'D')
#define ADC_CMD_ISUP FOURCC('I', 'S', 'U', 'P')
#define ADC_CMD_IGPA FOURCC('I', 'G', 'P', 'A')
#define ADC_CMD_ISTA FOURCC('I', 'S', 'T', 'A')
#define ADC_CMD_IINF FOURCC('I', 'I', 'N', 'F')
#define ADC_CMD_IMSG FOURCC('I', 'M', 'S', 'G')
#define ADC_CMD_IHIS FOURCC('I', 'H', 'I', 'S') /* HIS0: end of a replay */
#define ADC_CMD_IQUI FOURCC('I', 'Q', 'U', 'I')

/* Handshake and login/passwordstuff */
#define ADC_CMD_HSUP FOURCC('H', 'S', 'U', 'P')
#define ADC_CMD_HPAS FOURCC('H', 'P', 'A', 'S')
#define ADC_CMD_HINF FOURCC('H', 'I', 'N', 'F')
#define ADC_CMD_BINF FOURCC('B', 'I', 'N', 'F')

/* This is a Admin extension */
#define ADC_CMD_HDSC FOURCC('H', 'D', 'S', 'C')

/* Status/error messages */
#define ADC_CMD_HSTA FOURCC('H', 'S', 'T', 'A')
#define ADC_CMD_DSTA FOURCC('D', 'S', 'T', 'A')
/* The echo spelling of DSTA: a client that refuses a CTM it received as ECTM
   answers in kind, so a reader of one must know the other. */
#define ADC_CMD_ESTA FOURCC('E', 'S', 'T', 'A')

/* searches */
#define ADC_CMD_BSCH FOURCC('B', 'S', 'C', 'H')
#define ADC_CMD_DSCH FOURCC('D', 'S', 'C', 'H')
#define ADC_CMD_ESCH FOURCC('E', 'S', 'C', 'H')
#define ADC_CMD_FSCH FOURCC('F', 'S', 'C', 'H')
#define ADC_CMD_DRES FOURCC('D', 'R', 'E', 'S')
#define ADC_CMD_URES FOURCC('U', 'R', 'E', 'S')

/* PFSR: partial file sharing responses */
#define ADC_CMD_DPSR FOURCC('D', 'P', 'S', 'R')
#define ADC_CMD_FPSR FOURCC('F', 'P', 'S', 'R')

/* invalid partial file sharing responses (spam) */
#define ADC_CMD_BPSR FOURCC('B', 'P', 'S', 'R')
#define ADC_CMD_EPSR FOURCC('E', 'P', 'S', 'R')

/* invalid search results (spam) */
#define ADC_CMD_BRES FOURCC('B', 'R', 'E', 'S')
#define ADC_CMD_ERES FOURCC('E', 'R', 'E', 'S')
#define ADC_CMD_FRES FOURCC('F', 'R', 'E', 'S')

/* connection setup */
#define ADC_CMD_DCTM FOURCC('D', 'C', 'T', 'M')
#define ADC_CMD_DRCM FOURCC('D', 'R', 'C', 'M')
#define ADC_CMD_ECTM FOURCC('E', 'C', 'T', 'M')
#define ADC_CMD_ERCM FOURCC('E', 'R', 'C', 'M')
#define ADC_CMD_BCTM FOURCC('B', 'C', 'T', 'M') /* never legitimate */
#define ADC_CMD_FCTM FOURCC('F', 'C', 'T', 'M') /* never legitimate */
#define ADC_CMD_BRCM FOURCC('B', 'R', 'C', 'M') /* never legitimate */
#define ADC_CMD_FRCM FOURCC('F', 'R', 'C', 'M') /* never legitimate */
#define ADC_CMD_DNAT FOURCC('D', 'N', 'A', 'T') /* NATT: NAT Extension */
#define ADC_CMD_DRNT FOURCC('D', 'R', 'N', 'T') /* NATT: NAT Extension */
#define ADC_CMD_ENAT FOURCC('E', 'N', 'A', 'T')
#define ADC_CMD_ERNT FOURCC('E', 'R', 'N', 'T')
#define ADC_CMD_BNAT FOURCC('B', 'N', 'A', 'T') /* never legitimate */
#define ADC_CMD_FNAT FOURCC('F', 'N', 'A', 'T') /* never legitimate */
#define ADC_CMD_BRNT FOURCC('B', 'R', 'N', 'T') /* never legitimate */
#define ADC_CMD_FRNT FOURCC('F', 'R', 'N', 'T') /* never legitimate */

/* chat messages */
#define ADC_CMD_BMSG FOURCC('B', 'M', 'S', 'G')
#define ADC_CMD_DMSG FOURCC('D', 'M', 'S', 'G')
#define ADC_CMD_EMSG FOURCC('E', 'M', 'S', 'G')
#define ADC_CMD_FMSG FOURCC('F', 'M', 'S', 'G')

/* disallowed messages */
#define ADC_CMD_DINF FOURCC('D', 'I', 'N', 'F')
#define ADC_CMD_EINF FOURCC('E', 'I', 'N', 'F')
#define ADC_CMD_FINF FOURCC('F', 'I', 'N', 'F')
#define ADC_CMD_BQUI FOURCC('B', 'Q', 'U', 'I')
#define ADC_CMD_DQUI FOURCC('D', 'Q', 'U', 'I')
#define ADC_CMD_EQUI FOURCC('E', 'Q', 'U', 'I')
#define ADC_CMD_FQUI FOURCC('F', 'Q', 'U', 'I')

/* UCMD Extension */
#define ADC_CMD_BCMD FOURCC('B', 'C', 'M', 'D')
#define ADC_CMD_DCMD FOURCC('D', 'C', 'M', 'D')
#define ADC_CMD_ECMD FOURCC('E', 'C', 'M', 'D')
#define ADC_CMD_FCMD FOURCC('F', 'C', 'M', 'D')
#define ADC_CMD_HCMD FOURCC('H', 'C', 'M', 'D')
#define ADC_CMD_ICMD FOURCC('I', 'C', 'M', 'D')

/* HBRI Extension (hybrid IPv4/IPv6 connectivity) */
#define ADC_CMD_ITCP                                                           \
  FOURCC('I', 'T', 'C', 'P') /* hub -> client: protocol validation request */
#define ADC_CMD_HTCP                                                           \
  FOURCC('H', 'T', 'C', 'P') /* client -> hub: reply protocol */

/* BBS0 Extension (bulletin boards) */
#define ADC_CMD_IBBD                                                           \
  FOURCC('I', 'B', 'B', 'D') /* hub -> client: board descriptor */
#define ADC_CMD_HBBL                                                           \
  FOURCC('H', 'B', 'B', 'L') /* client -> hub: subscribe / resume / cancel, or \
                                request a single index entry */
#define ADC_CMD_IBBL                                                           \
  FOURCC('I', 'B', 'B', 'L') /* hub -> client: index entry (or tombstone) */
#define ADC_CMD_HBBP                                                           \
  FOURCC('H', 'B', 'B', 'P') /* client -> hub: submit or withdraw a post */

/* Reserved by BBS0: never sent on any connection. It is the FOURCC that opens
   a post document, whose header is a whole ADC message so that a client can
   read it with the parser it already has. The hub never sees a document. */
#define ADC_CMD_IBB0 FOURCC('I', 'B', 'B', '0')

#define ADC_INF_FLAG_IPV4_ADDR "I4"     /* ipv4 address */
#define ADC_INF_FLAG_IPV6_ADDR "I6"     /* ipv6 address */
#define ADC_INF_FLAG_IPV4_UDP_PORT "U4" /* port number */
#define ADC_INF_FLAG_IPV6_UDP_PORT "U6" /* port number */
#define ADC_INF_FLAG_IPV4_TCP_PORT "P4" /* tcp port number (HBRI) */
#define ADC_INF_FLAG_IPV6_TCP_PORT "P6" /* tcp port number (HBRI) */
#define ADC_INF_FLAG_TOKEN "TO"         /* token (HBRI) */
#define ADC_INF_FLAG_CLIENT_TYPE "CT"   /* client type */
#define ADC_INF_FLAG_PRIVATE_ID "PD"    /* private id, aka PID */
#define ADC_INF_FLAG_CLIENT_ID "ID"     /* client id, aka CID */
#define ADC_INF_FLAG_NICK "NI"          /* nick name */
#define ADC_INF_FLAG_DESCRIPTION "DE"   /* user description */

#define ADC_INF_FLAG_USER_AGENT_PRODUCT "AP" /* software name */
#define ADC_INF_FLAG_USER_AGENT_VERSION "VE" /* software version */

#define ADC_INF_FLAG_SUPPORT "SU" /* support (extensions, feature cast) */
#define ADC_INF_FLAG_SHARED_SIZE                                               \
  "SS"                                 /* size of total files shared in bytes  \
                                        */
#define ADC_INF_FLAG_SHARED_FILES "SF" /* number of files shared */
#define ADC_INF_FLAG_UPLOAD_SPEED                                              \
  "US" /* maximum upload speed achieved in bytes/sec */
#define ADC_INF_FLAG_DOWNLOAD_SPEED                                            \
  "DS" /* maximum download speed achieved in bytes/sec */
#define ADC_INF_FLAG_UPLOAD_SLOTS                                              \
  "SL" /* maximum upload slots (concurrent uploads) */
#define ADC_INF_FLAG_AUTO_SLOTS                                                \
  "AS" /* automatic slot if upload speed is less than this in bytes/sec */
#define ADC_INF_FLAG_AUTO_SLOTS_MAX                                            \
  "AM" /* maximum number of automatic slots                                    \
        */
#define ADC_INF_FLAG_COUNT_HUB_NORMAL                                          \
  "HN" /* user is logged into this amount of hubs as a normal user (guest) */
#define ADC_INF_FLAG_COUNT_HUB_REGISTER                                        \
  "HR" /* user is logged into this amount of hubs as a registered user         \
          (password) */
#define ADC_INF_FLAG_COUNT_HUB_OPERATOR                                        \
  "HO" /* user is logged into this amount of hubs as an operator */
#define ADC_INF_FLAG_AWAY "AW"    /* away flag, 1=away, 2=extended away */
#define ADC_INF_FLAG_REFERER "RF" /* URL to referer in case of hub redirect */
#define ADC_INF_FLAG_EMAIL "EM"   /* E-mail address */

#define ADC_MSG_FLAG_ACTION "ME"  /* message is an *action* message */
#define ADC_MSG_FLAG_PRIVATE "PM" /* message is a private message */
#define ADC_MSG_FLAG_RICH_TEXT                                                 \
  "RT" /* RTF0: "1" = message is rich text formatted */
#define ADC_MSG_FLAG_TIMESTAMP                                                 \
  "TS" /* time the hub relayed the message, in seconds since the Unix epoch */
#define ADC_MSG_FLAG_HISTORY "HI" /* HIS0: "1" = replayed from history */
#define ADC_MSG_FLAG_NICK "NI"    /* HIS0: who said a replayed line */
#define ADC_MSG_FLAG_CID "ID"     /* HIS0: their client ID */
#define ADC_INF_FLAG_HISTORY_TIME                                              \
  "HT" /* HIS0: hub time of the newest main-chat line the client holds; first \
          INF only, and never relayed */
#define ADC_HIS_FLAG_COUNT "CT" /* HIS0: lines replayed */
#define ADC_HIS_FLAG_GAP "GP"   /* HIS0: "1" = history did not reach back to HT */

/* BBS0 named parameters.
 *
 * Only the names this extension introduces are listed here; BBS0 also reuses
 * TR, SI, ID, NI, DE, TS, RT, RM, FC and TL with the meanings they carry
 * elsewhere, so those macros are shared with the INF/SCH/RES/QUI/STA sets. */
#define ADC_BBS_FLAG_BOARD "BD"      /* board name (protocol text, not user text) */
#define ADC_BBS_FLAG_PERMISSIONS "PE" /* bitmask of what this session may do */
#define ADC_BBS_FLAG_MAX_SIZE "MS"   /* largest post document the board accepts */
#define ADC_BBS_FLAG_OLDEST "OT"     /* oldest timestamp the hub will replay */
#define ADC_BBS_FLAG_NUM_POSTS "NP"  /* posts indexed, excluding tombstones */
#define ADC_BBS_FLAG_SUBJECT "SJ"    /* post subject (SU is not reused: it is
                                        bound too tightly to feature lists) */
#define ADC_BBS_FLAG_THREAD "TH"     /* TTH of the thread root, derived by the hub */
#define ADC_BBS_FLAG_PARENT "PA"     /* TTH of the post being replied to */
#define ADC_BBS_FLAG_COMPOSED "DA"   /* author's claimed time of composition */
#define ADC_BBS_FLAG_REMOVED "RM"    /* "1" = board gone / post withdrawn */

/* Permission bits carried in the BBS0 "PE" field, added together in the manner
 * of the INF "CT" field. PE tells a client what to offer the user; it is not a
 * security boundary, and every operation is re-checked when it arrives. */
#define ADC_BBS_PERM_SUBSCRIBE 1     /* receive the board's index entries */
#define ADC_BBS_PERM_POST 2          /* start a new thread */
#define ADC_BBS_PERM_REPLY 4         /* reply to an existing post */
#define ADC_BBS_PERM_WITHDRAW_OWN 8  /* withdraw a post of one's own */
#define ADC_BBS_PERM_WITHDRAW_ANY 16 /* withdraw any post on the board */

/* Status message flags (ADC "General defined fields"), used on ISTA. */
#define ADC_STA_FLAG_FOURCC "FC"        /* the command the status refers to */
#define ADC_STA_FLAG_PROTOCOL "PR"      /* the protocol a refused CTM/RCM named */
#define ADC_STA_FLAG_MISSING_FIELD "FM" /* name of a missing required field */
#define ADC_STA_FLAG_BAD_FIELD "FB"     /* name of an invalid field */

#define ADC_SCH_FLAG_INCLUDE "AN" /* include given search term */
#define ADC_SCH_FLAG_EXCLUDE "NO" /* exclude given search term */
#define ADC_SCH_FLAG_FILE_EXTENSION                                            \
  "EX" /* search only for files with the given file extension */
#define ADC_SCH_FLAG_FILE_TYPE                                                 \
  "TY" /* search only for files with this file type (separate type) */
#define ADC_SCH_FLAG_LESS_THAN                                                 \
  "LE" /* search for files with this size or less */
#define ADC_SCH_FLAG_GREATER_THAN                                              \
  "GE" /* search for files with this size or greater */
#define ADC_SCH_FLAG_EQUAL                                                     \
  "EQ"                          /* search only for files with this exact size  \
                                 */
#define ADC_SCH_FLAG_TOKEN "TO" /* use this token for search replies */
#define ADC_SCH_FLAG_TTH "TR"   /* search for a file with this exact TTH root */
#define ADC_SCH_FLAG_SUDP_KEY "KY" /* SUDP: encrypt the UDP result with this key */

#define ADC_RES_FLAG_FILE_NAME "FN" /* file name */
#define ADC_RES_FLAG_FILE_SIZE "SI" /* file size */
#define ADC_RES_FLAG_UPLOAD_SLOTS                                              \
  "SL" /* number of upload slots available (if > 0, download is possible) */
#define ADC_RES_FLAG_TOKEN                                                     \
  "TO" /* token, same as the token in the search request */

#define ADC_QUI_FLAG_TIME_LEFT                                                 \
  "TL" /* time in seconds before reconnect is allowed, or -1 forever */
#define ADC_QUI_FLAG_MESSAGE "MS" /* kick/leave message */
#define ADC_QUI_FLAG_DISCONNECT                                                \
  "DI" /* all further transfers with this user should be disconnected */
#define ADC_QUI_FLAG_REDIRECT "RD" /* redirect to URL */
#define ADC_QUI_FLAG_KICK_OPERATOR                                             \
  "ID" /* SID of operator who disconnected the user */

#define ADC_SUP_FLAG_ADD "AD"
#define ADC_SUP_FLAG_REMOVE "RM"

#define ADC_CLIENT_TYPE_BOT "1"
#define ADC_CLIENT_TYPE_REGISTERED_USER "2"
#define ADC_CLIENT_TYPE_OPERATOR "4"
#define ADC_CLIENT_TYPE_HUBBOT "5"      /* 1 + 4 */
#define ADC_CLIENT_TYPE_SUPER_USER "12" /* 8 + 4 */
#define ADC_CLIENT_TYPE_ADMIN "20"      /* 16 + 4 = hub owner */
#define ADC_CLIENT_TYPE_HUB "32"        /* the hub itself */

/* ADC ISTA/IQUI status error codes.
 *
 * On the wire a status code is three digits: a leading severity digit (see
 * enum msg_status_level - 0 info, 1 recoverable, 2 fatal) followed by these
 * two-digit error codes. set_status_code() in hub.c combines the two. Values
 * follow the ADC specification's general defined codes. */
#define ADC_STATUS_GENERIC 0        /* 00: generic / undefined */
#define ADC_STATUS_HUB_GENERIC 10   /* 10: generic hub error */
#define ADC_STATUS_HUB_FULL 11      /* 11: hub is full */
#define ADC_STATUS_HUB_DISABLED 12  /* 12: hub is disabled */
#define ADC_STATUS_LOGIN_GENERIC 20 /* 20: generic login/access error */
#define ADC_STATUS_NICK_INVALID                                                \
  21 /* 21: invalid nick (formatting/length/charset) */
#define ADC_STATUS_NICK_TAKEN 22         /* 22: nick already taken */
#define ADC_STATUS_INVALID_PASSWORD 23   /* 23: invalid password */
#define ADC_STATUS_CID_TAKEN 24          /* 24: CID already taken */
#define ADC_STATUS_ACCESS_DENIED                                               \
  25 /* 25: session lacks the permission the operation needs (FC field) */
#define ADC_STATUS_REGISTERED_ONLY 26    /* 26: registered users only */
#define ADC_STATUS_INVALID_PID 27        /* 27: invalid PID */
#define ADC_STATUS_DISCONNECT_GENERIC 30 /* 30: generic kick/ban/disconnect */
#define ADC_STATUS_BANNED_PERMANENTLY 31 /* 31: permanently banned */
#define ADC_STATUS_BANNED_TEMPORARILY                                          \
  32                                   /* 32: temporarily banned (TL seconds) */
#define ADC_STATUS_PROTOCOL_GENERIC 40 /* 40: generic protocol error */
#define ADC_STATUS_TRANSFER_PROTOCOL 41 /* 41: transfer protocol unsupported */
#define ADC_STATUS_CONNECT_FAILED 42    /* 42: direct connection failed */
#define ADC_STATUS_INF_FIELD_BAD                                               \
  43 /* 43: required INF field missing or bad (FC field) */
#define ADC_STATUS_NO_COMMON_HASH 47 /* 47: no common hash algorithm */

/* BBS0 status codes. The extension defines no success message, so a status
 * from the hub always means something went wrong, and all of these are sent at
 * severity 1: none is a reason to disconnect a client. Where an existing ADC
 * code above describes the condition it is used instead of one of these. */
#define ADC_STATUS_BBS_GENERIC                                                 \
  70 /* 70: generic bulletin board error -- unknown parent, duplicate post,    \
        too many subscriptions */
#define ADC_STATUS_BBS_NO_BOARD 71   /* 71: no such board (BD field) */
#define ADC_STATUS_BBS_TOO_LARGE 72  /* 72: post document too large (MS field) */
#define ADC_STATUS_BBS_RATE_LIMIT 75 /* 75: posting rate exceeded (TL field) */
#define ADC_STATUS_BBS_NO_ENTRY                                                \
  76 /* 76: no index entry for the requested post */

#endif /* HAVE_UHUB_ADC_CONSTANTS_H */
