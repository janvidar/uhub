#include "system.h"
#include "util/floodctl.h"

/* How many of 'sent' messages in one second get through a limit of 'max' in 'window'. */
static size_t floodctl_allowed(size_t max, size_t window, size_t sent)
{
	struct flood_control ctl;
	size_t allowed = 0;
	size_t n;

	flood_control_reset(&ctl);
	for (n = 0; n < sent; n++)
		if (!flood_control_check(&ctl, max, window, 1000))
			allowed++;
	return allowed;
}

/* flood_ctl_chat=N allows N messages in the window, as the configuration says. */
EXO_TEST(floodctl_allows_max_count_1, { return floodctl_allowed(1, 5, 10) == 1; });
EXO_TEST(floodctl_allows_max_count_2, { return floodctl_allowed(2, 5, 10) == 2; });
EXO_TEST(floodctl_allows_max_count_3, { return floodctl_allowed(3, 5, 10) == 3; });
EXO_TEST(floodctl_allows_max_count_20, { return floodctl_allowed(20, 5, 30) == 20; });

/* 0 for either is no flood control at all. */
EXO_TEST(floodctl_zero_count_is_off, { return floodctl_allowed(0, 5, 50) == 50; });
EXO_TEST(floodctl_zero_window_is_off, { return floodctl_allowed(3, 0, 50) == 50; });

/* Once the window has passed, the count starts over. */
EXO_TEST(floodctl_a_new_window_starts_over, {
	struct flood_control ctl;
	flood_control_reset(&ctl);
	if (flood_control_check(&ctl, 2, 5, 1000)) return 0;
	if (flood_control_check(&ctl, 2, 5, 1001)) return 0;
	if (!flood_control_check(&ctl, 2, 5, 1002)) return 0;
	/* Flooding moved the window on to 1002; a message after it is allowed again. */
	return !flood_control_check(&ctl, 2, 5, 1008);
});

/* Going on flooding keeps the window moving, so waiting out the first one is not enough. */
EXO_TEST(floodctl_flooding_on_extends_the_window, {
	struct flood_control ctl;
	flood_control_reset(&ctl);
	flood_control_check(&ctl, 1, 5, 1000);
	if (!flood_control_check(&ctl, 1, 5, 1004)) return 0;
	return flood_control_check(&ctl, 1, 5, 1008);
});
