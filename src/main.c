#include <signal.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <sys/stat.h>
#include "util.h"
#include "log.h"
#include "config.h"
#include "chipvpn.h"

volatile sig_atomic_t quit = 0;

void terminate(int type) {
	(void)type;

	quit = 1;
}

static bool chipvpn_is_controller(const char *arg) {
	return strncmp(arg, "tcp://", 6) == 0;
}

static void chipvpn_load_config(chipvpn_t *vpn, const char *path) {
	struct stat st;
	char *config = (stat(path, &st) == 0 && S_ISREG(st.st_mode)) ? chipvpn_read_file(path) : NULL;
	if(!config) {
		LOG_ERR("unable to open config %s\n", path);
		return;
	}

	chipvpn_config_command(vpn, config);
	free(config);
}

int chipvpn_main(int argc, char const *argv[]) {
	srand((unsigned int)time(NULL));

	signal(SIGINT, terminate);
	signal(SIGTERM, terminate);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, terminate);
	signal(SIGQUIT, terminate);

	setbuf(stdout, 0);

	/* arguments are config files plus an optional tcp://ip:port controller */
	const char *controller = NULL;
	for(int i = 1; i < argc; i++) {
		if(chipvpn_is_controller(argv[i])) {
			controller = argv[i];
		}
	}

	chipvpn_log_tty_lock();

	chipvpn_t vpn = {0};

	if(!chipvpn_init(&vpn, controller)) {
		chipvpn_log_tty_unlock();
		LOG_ERR("unable to initialise chipvpn\n");
		return 1;
	}

	for(int i = 1; i < argc; i++) {
		if(!chipvpn_is_controller(argv[i])) {
			chipvpn_load_config(&vpn, argv[i]);
		}
	}

	while(!quit) {
		chipvpn_poll(&vpn, 200);
		if(!quit) {
			chipvpn_service(&vpn);
		}
	}

	chipvpn_log_tty_unlock();
	LOG_INFO("interrupt received\n");

	chipvpn_cleanup(&vpn);

	LOG_INFO("exiting...\n");

	return 0;
}

int main(int argc, char const *argv[]) {
	printf("\n");
	printf(" ██████╗██╗  ██╗██╗██████╗ ██╗   ██╗██████╗ ███╗   ██╗\n");
	printf("██╔════╝██║  ██║██║██╔══██╗██║   ██║██╔══██╗████╗  ██║\n");
	printf("██║     ███████║██║██████╔╝██║   ██║██████╔╝██╔██╗ ██║\n");
	printf("██║     ██╔══██║██║██╔═══╝ ╚██╗ ██╔╝██╔═══╝ ██║╚██╗██║\n");
	printf("╚██████╗██║  ██║██║██║      ╚████╔╝ ██║     ██║ ╚████║\n");
	printf(" ╚═════╝╚═╝  ╚═╝╚═╝╚═╝       ╚═══╝  ╚═╝     ╚═╝  ╚═══╝\n");
	printf("\n");

	LOG_INFO("chipvpn v%llu\n", CHIPVPN_VERSION);
	LOG_INFO("compiled on %s %s\n", __DATE__, __TIME__);

	if(!(argc > 1 && argv[1] != NULL)) {
		LOG_ERR("config path required\n");
		exit(1);
	}

	return chipvpn_main(argc, argv);
}
