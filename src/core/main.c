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

#include "system.h"
#include "uhub_limits.h"
#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include "network/network.h"
#include "network/notify.h"
#include "core/auth.h"
#include "core/config.h"
#include "core/pluginloader.h"
#include "core/hub.h"
#include "core/regserver.h"
#include "util/getopt.h" /* bundled getopt on platforms without one (NEED_GETOPT; e.g. Windows) */

#ifndef WIN32
#include <sys/wait.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <openssl/rand.h>
#endif

#ifdef SYSTEMD
#include <systemd/sd-daemon.h>
#endif

/* Defined below check_configuration(), but used from main_loop() above it. */
static int load_configuration(struct hub_config* config, int allow_missing);

static int arg_verbose = 5;
static int arg_fork    = 0;
static int arg_check_config = 0;
static int arg_dump_config  = 0;
static int arg_link_key     = 0;
static int arg_have_config = 0;
static const char* arg_uid = 0;
static const char* arg_gid = 0;
static const char* arg_config  = 0;
static const char* arg_log = 0;
static const char* arg_pid = 0;
static int arg_log_syslog = 0;


#if !defined(WIN32)
extern struct hub_info* g_hub;

/* Wakes the reactor from a signal handler. The handlers are installed with
   SA_RESTART (so ordinary I/O is not disturbed by EINTR), which means merely
   setting hub->status does not break a blocking poll -- the syscall is
   restarted and the loop cannot observe the new status until the poll returns
   on its own (up to TIMEOUT_QUEUE_MAX seconds on an idle hub). Writing a byte
   to this self-pipe makes the (restarted) poll return at once, so shutdown and
   reload take effect immediately. */
static struct uhub_notify_handle* g_signal_wake = 0;

static void signal_wake_callback(struct uhub_notify_handle* handle, void* ptr)
{
	/* The wake itself is the point; the event loop re-checks hub->status once
	   the poll returns. Nothing to do here beyond draining the byte, which the
	   notify layer already did before invoking this callback. */
	(void) handle;
	(void) ptr;
}

/* The signal that asked for a shutdown, for the main loop to log. */
static volatile sig_atomic_t g_shutdown_signal = 0;

/* Async-signal-safe calls only. Logging in particular is not: when the signal
   interrupts the logger, it waits forever for a lock its own thread holds. */
void hub_handle_signal(int sig)
{
	struct hub_info* hub = g_hub;
	int err = errno;

	if (!hub)
		return;

	switch (sig)
	{
		case SIGPIPE:
			return; /* nothing to react to; do not wake the loop */

		case SIGHUP:
			hub->status = hub_status_restart;
			break;

		case SIGINT:
		case SIGTERM:
		default:
			g_shutdown_signal = sig;
			hub->status = hub_status_shutdown;
			break;
	}

	net_notify_signal_async(g_signal_wake);
	errno = err;
}

static int signals[] =
{
	SIGINT,  /* Interrupt the application */
	SIGTERM, /* Terminate the application */
	SIGPIPE, /* prevent sigpipe from kills the application */
	SIGHUP,  /* reload configuration */
	0
};

/*
 * Hold back the signals that change hub->status while the configuration is
 * being (re)read, and let them through once it is in place: hub_set_variables()
 * sets the status itself, which would lose a shutdown or reload asked for in
 * the meantime. It also keeps a SIGHUP that comes before the handlers are
 * installed from killing the process.
 */
static void hold_signals(int hold)
{
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGHUP);
	sigprocmask(hold ? SIG_BLOCK : SIG_UNBLOCK, &set, NULL);
}

void setup_signal_handlers(struct hub_info* hub)
{
	(void) hub;
	sigset_t sig_set;
	struct sigaction act;
	int i;

	/* Self-pipe the handlers use to break the reactor out of a blocking poll.
	   Created before the handlers are armed so it is always valid when one fires
	   (net_initialize() has already set up the backend by this point). */
	g_signal_wake = net_notify_create(signal_wake_callback, 0);
	if (!g_signal_wake)
		LOG_ERROR("Unable to create signal wake pipe; shutdown may be delayed.");

	sigemptyset(&sig_set);
	act.sa_mask = sig_set;
	act.sa_flags = SA_ONSTACK | SA_RESTART;
	act.sa_handler = hub_handle_signal;

	for (i = 0; signals[i]; i++)
	{
		if (sigaction(signals[i], &act, 0) != 0)
		{
			LOG_ERROR("Error setting signal handler %d", signals[i]);
		}
	}
}

void shutdown_signal_handlers(struct hub_info* hub)
{
	(void) hub;
	if (g_signal_wake)
	{
		net_notify_destroy(g_signal_wake);
		g_signal_wake = 0;
	}
}
#endif /* !WIN32 */


#ifndef WIN32
/* --------------------------------------------------------------------------
 * Multi-process "logical hub" launcher.
 *
 * When `workers` > 1 the top-level process becomes a master that forks N worker
 * processes. Each worker is a normal single-threaded hub, but with config
 * overridden so the workers share the client port (SO_REUSEPORT) and link to
 * one another over Unix sockets in a private runtime directory, presenting one
 * roster and SID space. The master serves no clients; it only supervises and
 * restarts workers, passes SIGHUP on to them, and tears them down on exit.
 * -------------------------------------------------------------------------- */

static int   g_worker_index = -1; /* >= 0 inside a worker, else master/single */
static int   g_worker_count = 0;
static char  g_worker_secret[33] = {0};
static char  g_worker_dir[80] = {0}; /* leaves room for "/wN.sock" in a sun_path */
static pid_t* g_worker_pids = 0;
static pid_t g_master_pid = 0;
static int   g_ready_pipe[2] = { -1, -1 }; /* a worker writes its index here once it serves clients */
static const int master_signals[] = { SIGTERM, SIGINT, SIGHUP, SIGCHLD, SIGUSR1, 0 };

static int resolve_worker_count(int configured)
{
	if (configured == 0)
	{
		long n = sysconf(_SC_NPROCESSORS_ONLN);
		return (n > 0) ? (int) n : 1;
	}
	return configured;
}

static void set_config_str(char** field, const char* value)
{
	hub_free(*field);
	*field = hub_strdup(value);
}

/* In a worker: override config so this process is node g_worker_index of a
   g_worker_count cluster, sharing the port and meshed over Unix sockets. */
static void apply_worker_overrides(struct hub_config* cfg)
{
	char path[128];
	char peers[8192];
	int j;

	if (g_worker_index < 0)
		return;

	cfg->server_reuseport = 1;
	cfg->node_count = g_worker_count;
	cfg->node_id = g_worker_index;
	set_config_str(&cfg->link_secret, g_worker_secret);

	snprintf(path, sizeof(path), "%s/w%d.sock", g_worker_dir, g_worker_index);
	set_config_str(&cfg->link_socket, path);

	/* Connect only to lower-indexed workers, so each pair is linked once. */
	peers[0] = 0;
	for (j = 0; j < g_worker_index; j++)
	{
		char one[128];
		snprintf(one, sizeof(one), "%s%s/w%d.sock", (j ? "," : ""), g_worker_dir, j);
		strncat(peers, one, sizeof(peers) - strlen(peers) - 1);
	}
	set_config_str(&cfg->link_peer, peers);
}

/* Never runs: the master keeps its signals blocked and takes them with
   sigwait(). Installed because a signal whose disposition is to be ignored, as
   SIGCHLD's is by default, may be discarded even while blocked. */
static void master_signal(int sig)
{
	(void) sig;
}

/* Tell the service manager, if there is one, that the hub is up. Only the process
   it started may do so (NotifyAccess=main). */
static void notify_service_manager(void)
{
#ifdef SYSTEMD
	sd_notifyf(0, "READY=1\n"
	              "MAINPID=%lu", (unsigned long) getpid());
#endif
}

/* In a worker: let the master know this one is up. SIGUSR1 only wakes it; the pipe
   says which worker it was, since signals of the same kind are not counted. */
static void worker_report_ready(void)
{
	unsigned short index = (unsigned short) g_worker_index;
	if (g_ready_pipe[1] == -1)
		return;
	if (write(g_ready_pipe[1], &index, sizeof(index)) == (ssize_t) sizeof(index) && getppid() == g_master_pid)
		kill(g_master_pid, SIGUSR1);
	close(g_ready_pipe[1]);
	g_ready_pipe[1] = -1;
}

static pid_t spawn_worker(int index, int count);

int main_loop(); /* forward */

static int run_master(int n)
{
	struct hub_config cfg;
	char dir[sizeof(g_worker_dir)];
	int len;
	unsigned char rnd[16];
	struct sigaction act;
	sigset_t set;
	int stop = 0;
	int i;
	int failed = 0;
	int ready = 0;       /* workers that have started, and ... */
	char* is_ready;      /* ... which ones */

	if (read_config(arg_config, &cfg, !arg_have_config) == -1)
		return -1;
	if (!hub_prepare_certificates(&cfg))
	{
		free_config(&cfg);
		return -1;
	}
	len = snprintf(dir, sizeof(dir), "%s/uhub-XXXXXX", cfg.worker_socket_dir);
	free_config(&cfg);
	if (len < 0 || (size_t) len >= sizeof(dir))
	{
		LOG_FATAL("Unable to create worker socket directory: worker_socket_dir is too long");
		return -1;
	}

	/* Private runtime directory for the inter-worker sockets. mkdtemp() makes a
	   new one (mode 0700) or fails: with a name another user could guess and
	   create first, that user would own the directory the sockets are in. */
	if (!mkdtemp(dir))
	{
		LOG_FATAL("Unable to create worker socket directory %s: %s", dir, strerror(errno));
		return -1;
	}
	snprintf(g_worker_dir, sizeof(g_worker_dir), "%s", dir);

	/* Ephemeral shared link secret (memory only), hex-encoded. */
	if (RAND_bytes(rnd, sizeof(rnd)) != 1)
	{
		LOG_FATAL("Unable to generate worker link secret");
		rmdir(dir);
		return -1;
	}
	for (i = 0; i < (int) sizeof(rnd); i++)
		snprintf(g_worker_secret + i * 2, 3, "%02x", rnd[i]);

	g_worker_pids = (pid_t*) hub_malloc_zero((size_t) n * sizeof(pid_t));
	if (!g_worker_pids)
		return -1;

	if (pipe(g_ready_pipe) == -1)
	{
		LOG_FATAL("Unable to create a pipe for the workers: %s", strerror(errno));
		hub_free(g_worker_pids);
		g_worker_pids = 0;
		rmdir(dir);
		return -1;
	}
	for (i = 0; i < 2; i++)
		fcntl(g_ready_pipe[i], F_SETFD, FD_CLOEXEC);
	fcntl(g_ready_pipe[0], F_SETFL, O_NONBLOCK);
	is_ready = (char*) hub_malloc_zero((size_t) n);
	g_master_pid = getpid();

	memset(&act, 0, sizeof(act));
	act.sa_handler = master_signal;
	sigemptyset(&set);
	for (i = 0; master_signals[i]; i++)
	{
		sigaction(master_signals[i], &act, 0);
		sigaddset(&set, master_signals[i]);
	}

	/* Blocked before the first fork, so that no signal is missed between
	   looking for dead workers and waiting for the next one. */
	sigprocmask(SIG_BLOCK, &set, NULL);

	LOG_INFO("Starting logical hub with %d worker processes (sockets in %s)", n, dir);
	for (i = 0; i < n; i++)
		g_worker_pids[i] = spawn_worker(i, n);

	while (!stop)
	{
		int status;
		int sig = 0;
		pid_t dead;

		while (!stop && (dead = waitpid(-1, &status, WNOHANG)) > 0)
		{
			for (i = 0; i < n; i++)
			{
				if (g_worker_pids[i] != dead)
					continue;

				/* A worker that reports failure failed to start -- its plugins
				   or boards did not load -- and so will every replacement:
				   they all run the same configuration. Respawning it would
				   only spin. A crash, or a clean exit, is still restarted. */
				if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
				{
					LOG_FATAL("worker %d (pid %d) failed to start; stopping the hub", i, (int) dead);
					g_worker_pids[i] = 0;
					stop = 1;
					failed = 1;
					break;
				}
				LOG_WARN("worker %d (pid %d) exited; restarting", i, (int) dead);
				g_worker_pids[i] = spawn_worker(i, n);
				break;
			}
		}

		if (stop || sigwait(&set, &sig) != 0)
			break;

		if (sig == SIGTERM || sig == SIGINT)
		{
			stop = 1;
		}
		else if (sig == SIGUSR1)
		{
			unsigned short index;
			while (read(g_ready_pipe[0], &index, sizeof(index)) == (ssize_t) sizeof(index))
			{
				/* A worker that replaces another reports again. */
				if (index >= n || is_ready[index])
					continue;
				is_ready[index] = 1;
				if (++ready == n)
				{
					LOG_INFO("All %d workers are up", n);
					notify_service_manager();
				}
			}
		}
		else if (sig == SIGHUP)
		{
			/* The workers re-read the configuration, each for itself. The
			   master has only its log to reopen, for a rotated file. */
			hub_log_shutdown();
			hub_log_initialize(arg_log, arg_log_syslog);
			hub_set_log_verbosity(arg_verbose);
			LOG_INFO("Reloading %d workers...", n);
			for (i = 0; i < n; i++)
				if (g_worker_pids[i] > 0)
					kill(g_worker_pids[i], SIGHUP);
		}
	}

	LOG_INFO("Shutting down %d workers...", n);
	for (i = 0; i < n; i++)
		if (g_worker_pids[i] > 0)
			kill(g_worker_pids[i], SIGTERM);
	for (i = 0; i < n; i++)
		if (g_worker_pids[i] > 0)
			waitpid(g_worker_pids[i], 0, 0);

	hub_free(g_worker_pids);
	g_worker_pids = 0;
	hub_free(is_ready);
	close(g_ready_pipe[0]);
	close(g_ready_pipe[1]);
	rmdir(dir);
	return failed ? 1 : 0;
}

static pid_t spawn_worker(int index, int count)
{
	pid_t pid = fork();
	if (pid == 0)
	{
		/* Worker: reset the master's signal dispositions (main_loop installs
		   the hub's own handlers) and re-enter as a hub with overridden config.
		   The signals main_loop holds back stay blocked until it is ready for
		   them, so one sent to a worker that is still starting is kept. */
		sigset_t set;
		int i;
		for (i = 0; master_signals[i]; i++)
			signal(master_signals[i], SIG_DFL);
		sigemptyset(&set);
		sigaddset(&set, SIGCHLD);
		sigprocmask(SIG_UNBLOCK, &set, NULL);
		close(g_ready_pipe[0]);
		g_ready_pipe[0] = -1;
		g_worker_index = index;
		g_worker_count = count;
		exit(main_loop());
	}
	if (pid < 0)
		LOG_ERROR("fork failed for worker %d: %s", index, strerror(errno));
	return pid;
}
#endif /* !WIN32 */

int main_loop()
{
	struct hub_config configuration;
	struct acl_handle acl;
	struct hub_info* hub = 0;
	int announce_pending = 0;
	int failed = 0;

#ifndef WIN32
	/* Top-level process: if configured for multiple workers, become the master
	   supervisor instead of serving directly. Workers (g_worker_index >= 0)
	   skip this and run as normal hubs below. */
	if (g_worker_index < 0)
	{
		struct hub_config cfg;
		int n;
		if (read_config(arg_config, &cfg, !arg_have_config) == -1)
			return -1;
		n = resolve_worker_count(cfg.workers);
		free_config(&cfg);
		if (n > 1)
			return run_master(n);
	}
#endif

	if (net_initialize() == -1)
		return -1;

	do
	{
#ifndef WIN32
		hold_signals(1);
#endif

		if (hub)
		{
			LOG_INFO("Reloading configuration files...");
			LOG_DEBUG("Hub status: %d", (int) hub->status);

			/* Reinitialize logs */
			hub_log_shutdown();
			hub_log_initialize(arg_log, arg_log_syslog);
			hub_set_log_verbosity(arg_verbose);
		}

		if (load_configuration(&configuration, !arg_have_config) == -1)
			return -1;

#ifndef WIN32
		apply_worker_overrides(&configuration);
#endif

		if (acl_initialize(&configuration, &acl) == -1)
			return -1;

		/*
		 * Don't restart networking when re-reading configuration.
		 * This might not be possible either, since we might have
		 * dropped our privileges to do so.
		 */
		if (!hub)
		{
			hub = hub_start_service(&configuration);
			if (!hub)
			{
				acl_shutdown(&acl);
				free_config(&configuration);
				net_destroy();
				hub_log_shutdown();
				return -1;
			}
#if !defined(WIN32)
			setup_signal_handlers(hub);
#endif /* ! WIN32 */
			announce_pending = 1;
		}

		hub_set_variables(hub, &acl);

		/* hub_set_variables() shuts the hub down when its plugins or boards
		   fail to load; that is a failure to start, and the exit status says so. */
		if (hub->status == hub_status_shutdown)
			failed = 1;

		/* Announce to the registration server once, at first start only (not on
		 * SIGHUP config reloads). command_info is built by hub_set_variables. */
		if (announce_pending)
		{
#ifndef WIN32
			/* Listening, with plugins and boards in place: the hub is up. */
			if (!failed && g_worker_index >= 0)
				worker_report_ready();
			else if (!failed)
				notify_service_manager();
#endif
			regserver_announce(hub);
			announce_pending = 0;
		}

#ifndef WIN32
		hold_signals(0);
#endif

		hub_event_loop(hub);

#ifndef WIN32
		if (g_shutdown_signal)
			LOG_INFO("%s. Shutting down...", g_shutdown_signal == SIGINT ? "Interrupted" : "Terminated");
#endif

		hub_free_variables(hub);
		acl_shutdown(&acl);
		free_config(&configuration);

	} while (hub->status == hub_status_restart);

#if !defined(WIN32)
	shutdown_signal_handlers(hub);
#endif

	if (hub)
	{
		hub_shutdown_service(hub);
	}

	net_destroy();
	hub_log_shutdown();
	return failed ? 1 : 0;
}


/*
 * Reads the hub configuration, then layers the msg_* status strings from the
 * separate file_messages file on top of it if one is configured. Sites that
 * only need a single early option (the worker count, the socket directory)
 * call read_config() directly -- the messages are irrelevant to those.
 */
static int load_configuration(struct hub_config* config, int allow_missing)
{
	if (read_config(arg_config, config, allow_missing) == -1)
	{
		/* read_config() has already applied the defaults, so the strings are
		   allocated even when parsing failed part way through. */
		free_config(config);
		return -1;
	}

	if (*config->file_messages && read_messages(config->file_messages, config) == -1)
	{
		free_config(config);
		return -1;
	}

	return 0;
}

int check_configuration(int dump)
{
	struct hub_config configuration;
	/* A missing file is only an error when one was actually named. Without
	   -c the hub runs on built-in defaults, so -s/-S must be able to show
	   those defaults -- which is exactly when they are most worth seeing. */
	int ret = load_configuration(&configuration, !arg_have_config);

	if (ret == -1)
	{
		fprintf(stderr, "ERROR\n");
		return 1;
	}

	if (dump)
	{
		dump_config(&configuration, dump > 1);
	}
	else
	{
		fprintf(stdout, "OK\n");
	}

	/* Which plugins this configuration would actually run is not answerable
	   from the option dump alone, since an empty file_plugins means the
	   built-in set rather than none. */
	plugin_dump_effective(&configuration);

	free_config(&configuration);
	return 0;
}


void print_version()
{
	fprintf(stdout, PRODUCT_STRING "\n");
	fprintf(stdout, COPYRIGHT "\n"
			"This is free software with ABSOLUTELY NO WARRANTY.\n\n");
	exit(0);
}


void print_usage(char* program)
{
	fprintf(stderr, "Usage: %s [options]\n\n", program);
	fprintf(stderr,
		"Options:\n"
		"   -v          Verbose mode. Add more -v's for higher verbosity.\n"
		"   -q          Quiet mode - no output\n"
		"   -f          Fork to background\n"
		"   -l <file>   Log messages to given file (default: stderr)\n"
		"   -c <file>   Specify configuration file (default: " SERVER_CONFIG ")\n"
		"   -C          Check configuration and return\n"
		"   -s          Show configuration parameters\n"
		"   -S          Show configuration parameters, but ignore defaults\n"
		"   -K          Print this hub's link key (for peers' link_keys) and return\n"
		"   -h          This message\n"
#ifndef WIN32
#ifdef SYSTEMD
		"   -L          Log messages to journal\n"
#else
		"   -L          Log messages to syslog\n"
#endif
		"   -u <user>   Run as given user\n"
		"   -g <group>  Run with given group permissions\n"
		"   -p <file>   Store pid in file (process id)\n"
#endif
		"   -V          Show version number.\n"
	);

	exit(0);
}


void parse_command_line(int argc, char** argv)
{
	int opt;
	while ((opt = getopt(argc, argv, "vqfc:l:hu:g:VCsSKLp:")) != -1)
	{
		switch (opt)
		{
			case 'V':
				print_version();
				break;

			case 'v':
				arg_verbose++;
				break;

			case 'q':
				arg_verbose = 0;
				break;

			case 'f':
				arg_fork = 1;
				break;

			case 'c':
				arg_config = optarg;
				arg_have_config = 1;
				break;

			case 'C':
				arg_check_config = 1;
				arg_have_config = 1;
				break;

			case 's':
				arg_dump_config = 1;
				arg_check_config = 1;
				break;

			case 'S':
				arg_dump_config = 2;
				arg_check_config = 1;
				break;

			case 'K':
				arg_link_key = 1;
				break;

			case 'l':
				arg_log = optarg;
				break;

			case 'L':
				arg_log_syslog = 1;
				break;

			case 'h':
				print_usage(argv[0]);
				break;

			case 'u':
				arg_uid = optarg;
				break;

			case 'g':
				arg_gid = optarg;
				break;

			case 'p':
				arg_pid = optarg;
				break;

			default:
				print_usage(argv[0]);
				break;
		}
	}

	if (arg_config == NULL)
	{
		arg_config = SERVER_CONFIG;
	}

	/* Clamp the accumulated verbosity to the valid log-level range so repeated
	   -v cannot drive the threshold past the highest level (log_plugin). */
	if (arg_verbose < 0)
		arg_verbose = 0;
	else if (arg_verbose > log_plugin + 1)
		arg_verbose = log_plugin + 1;

	hub_log_initialize(arg_log, arg_log_syslog);
	hub_set_log_verbosity(arg_verbose);
}


#ifndef WIN32
int drop_privileges()
{
	struct group* perm_group = 0;
	struct passwd* perm_user = 0;
	gid_t perm_gid = 0;
	uid_t perm_uid = 0;
	int gid_ok = 0;
	int ret = 0;

	if (arg_uid || arg_gid)
	{
		if (setgroups(0, NULL) == -1)
		{
			LOG_FATAL("Unable to clear supplementary groups.");
			return -1;
		}
	}

	if (arg_gid)
	{
		ret = 0;
		while ((perm_group = getgrent()) != NULL)
		{
			if (strcmp(perm_group->gr_name, arg_gid) == 0)
			{
				perm_gid = perm_group->gr_gid;
				ret = 1;
				break;
			}
		}

		endgrent();

		if (!ret)
		{
			LOG_FATAL("Unable to determine group id, check group name.");
			return -1;
		}

		LOG_TRACE("Setting group id %d (%s)", (int) perm_gid, arg_gid);
		ret = setgid(perm_gid);
		if (ret == -1)
		{
			LOG_FATAL("Unable to change group id, permission denied.");
			return -1;
		}
		gid_ok = 1;
	}

	if (arg_uid)
	{
		ret = 0;
		while ((perm_user = getpwent()) != NULL)
		{
			if (strcmp(perm_user->pw_name, arg_uid) == 0)
			{
				perm_uid = perm_user->pw_uid;
				if (!gid_ok)
					perm_gid = perm_user->pw_gid;
				ret = 1;
				break;
			}
		}

		endpwent();

		if (!ret)
		{
			LOG_FATAL("Unable to determine user id, check user name.");
			return -1;
		}

		if (!gid_ok) {
			LOG_TRACE("Setting group id %d (%s)", (int) perm_gid, arg_gid);
			ret = setgid(perm_gid);
			if (ret == -1)
			{
				LOG_FATAL("Unable to change group id, permission denied.");
				return -1;
			}
		}

		LOG_TRACE("Setting user id %d (%s)", (int) perm_uid, arg_uid);
		ret = setuid(perm_uid);
		if (ret == -1)
		{
			LOG_FATAL("Unable to change user id, permission denied.");
			return -1;
		}
	}

	/*
	 * Verify the drop actually took effect. setgid/setuid can appear to
	 * succeed yet leave a privileged id reachable (e.g. only the effective id
	 * changed, or a saved-set uid lingers), so confirm both the real and
	 * effective ids are the target and that root can no longer be regained. A
	 * silent half-drop is worse than not dropping at all -- abort rather than
	 * run on with more privilege than intended.
	 */
	if (arg_gid || (arg_uid && !gid_ok))
	{
		if (getgid() != perm_gid || getegid() != perm_gid)
		{
			LOG_FATAL("Group privilege drop did not take effect (gid is %d, wanted %d).",
				(int) getgid(), (int) perm_gid);
			return -1;
		}
	}

	if (arg_uid)
	{
		if (getuid() != perm_uid || geteuid() != perm_uid)
		{
			LOG_FATAL("User privilege drop did not take effect (uid is %d, wanted %d).",
				(int) getuid(), (int) perm_uid);
			return -1;
		}

		/* If we dropped away from root, root must no longer be reachable. */
		if (perm_uid != 0 && setuid(0) != -1)
		{
			LOG_FATAL("Able to regain root after dropping privileges; refusing to continue.");
			return -1;
		}
	}

	return 0;
}

int pidfile_create()
{
	if (arg_pid)
	{
		int fd = file_open_as_root(arg_pid, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		FILE* pidfile = (fd == -1) ? NULL : fdopen(fd, "w");
		if (!pidfile)
		{
			LOG_FATAL("Unable to write pid file %s: %s", arg_pid, strerror(errno));
			if (fd != -1)
				close(fd);
			return -1;
		}

		fprintf(pidfile, "%d", (int) getpid());
		fclose(pidfile);
	}
	return 0;
}

int pidfile_destroy()
{
	if (arg_pid)
	{
		return unlink(arg_pid);
	}
	return 0;
}

#endif /* WIN32 */


int main(int argc, char** argv)
{
	int ret = 0;

	parse_command_line(argc, argv);

	if (arg_check_config)
	{
		return check_configuration(arg_dump_config);
	}

	if (arg_link_key)
	{
		struct hub_config configuration;
		if (load_configuration(&configuration, !arg_have_config) == -1)
			return 1;
		ret = hub_print_link_key(&configuration);
		free_config(&configuration);
		return ret;
	}

#ifndef WIN32
	if (arg_fork)
	{
		ret = fork();
		if (ret == -1)
		{
			LOG_FATAL("Unable to fork to background!");
			return -1;
		}
		else if (ret == 0)
		{
			/* child process - detach from TTY. The descriptors stay taken: a
			   socket or a database that got number 1 or 2 would receive whatever
			   is printed to stdout or stderr. */
			int fd = open("/dev/null", O_RDWR);
			if (fd == -1)
			{
				LOG_FATAL("Unable to open /dev/null: %s", strerror(errno));
				return -1;
			}
			fflush(stdout);
			dup2(fd, 0);
			dup2(fd, 1);
			dup2(fd, 2);
			if (fd > 2)
				close(fd);
		}
		else
		{
			/* parent process */
			LOG_DEBUG("Forked to background\n");
			return 0;
		}
	}

	if (pidfile_create() == -1)
		return -1;

	if (drop_privileges() == -1)
		return -1;
#endif /* WIN32 */

	ret = main_loop();

#ifndef WIN32
	pidfile_destroy();
#endif

	return ret;
}

