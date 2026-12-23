#include "system.h"
#include "plugin_api/handle.h"

/*
 * Unit tests for how mod_auth_simple loads its account file. Whatever it does not
 * load is an account anybody can log in to as a guest, without its password.
 */

extern int mod_auth_simple_register(struct plugin_handle* plugin, const char* config);
extern int mod_auth_simple_unregister(struct plugin_handle* plugin);

#define MASI_FILE "test_mod_auth_simple.conf"

/* "Boss" after 'fill' other accounts. */
static int masi_write(int fill)
{
	FILE* f = fopen(MASI_FILE, "w");
	int i;
	if (!f)
		return 0;
	for (i = 0; i < fill; i++)
		fprintf(f, "user u%05d ppppppppppppppppppppppppppppppppppppppppppppppppp\n", i);
	fprintf(f, "admin Boss secret\n");
	return fclose(f) == 0;
}

static int masi_boss_found(int fill)
{
	struct plugin_handle p;
	struct auth_info info;
	int ok;
	memset(&p, 0, sizeof(p));
	memset(&info, 0, sizeof(info));
	if (!masi_write(fill))
		return 0;
	ok = mod_auth_simple_register(&p, "file=" MASI_FILE) == 0;
	if (ok)
	{
		ok = p.funcs.auth_get_user(&p, "boss", &info) == st_allow && info.credentials == auth_cred_admin;
		mod_auth_simple_unregister(&p);
	}
	remove(MASI_FILE);
	return ok;
}

EXO_TEST(masi_account_found, { return masi_boss_found(0); });

/* An account far past the 64 KiB that used to be read. */
EXO_TEST(masi_account_found_in_large_file, { return masi_boss_found(3000); });

/* A missing file is a mistake, not an empty set of accounts. */
EXO_TEST(masi_missing_file_refused, {
	struct plugin_handle p;
	memset(&p, 0, sizeof(p));
	remove(MASI_FILE);
	return mod_auth_simple_register(&p, "file=" MASI_FILE) != 0;
});

/* An account without a password would let anybody in under its nick. */
EXO_TEST(masi_line_without_password_refused, {
	struct plugin_handle p;
	FILE* f = fopen(MASI_FILE, "w");
	int ok;
	if (!f)
		return 0;
	fputs("user good secret\nadmin Boss\n", f);
	fclose(f);
	memset(&p, 0, sizeof(p));
	ok = mod_auth_simple_register(&p, "file=" MASI_FILE) != 0;
	remove(MASI_FILE);
	return ok;
});
