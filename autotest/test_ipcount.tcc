#include "system.h"
#include "core/ipcount.h"
#include "network/ipcalc.h"

/* Connections counted per address, which is what max_connections_per_ip and the
   posting limit of guests go by. An IPv6 customer has a whole /64. */

static struct ip_addr_encap ic_addr(const char* text)
{
	struct ip_addr_encap addr;
	memset(&addr, 0, sizeof(addr));
	ip_convert_to_binary(text, &addr);
	return addr;
}

/* How many are counted for 'b' after two connections from 'a'. */
static size_t ic_shared(const char* a, const char* b)
{
	struct ip_count* c = ipcount_create();
	struct ip_addr_encap addr_a = ic_addr(a);
	struct ip_addr_encap addr_b = ic_addr(b);
	size_t n;
	ipcount_increment(c, &addr_a);
	ipcount_increment(c, &addr_a);
	n = ipcount_get(c, &addr_b);
	ipcount_decrement(c, &addr_b);
	if (n && ipcount_get(c, &addr_a) != 1)
		n = 99;
	ipcount_destroy(c);
	return n;
}

EXO_TEST(ipcount_same_v4, { return ic_shared("192.0.2.1", "192.0.2.1") == 2; });
EXO_TEST(ipcount_other_v4, { return ic_shared("192.0.2.1", "192.0.2.2") == 0; });
EXO_TEST(ipcount_same_v6_network, { return ic_shared("2001:db8:1:2::1", "2001:db8:1:2:ffff::9") == 2; });
EXO_TEST(ipcount_other_v6_network, { return ic_shared("2001:db8:1:2::1", "2001:db8:1:3::1") == 0; });
EXO_TEST(ipcount_v4_mapped_kept_apart, { return ic_shared("::ffff:192.0.2.1", "::ffff:192.0.2.2") == 0; });
