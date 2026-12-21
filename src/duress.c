#include "duress.h"

/*
 *Logging wrapper for syslog with DEBUG compile flag wrapper.
 */
void dbg_log(int priority, const char *fmt, ...) {
#ifdef DEBUG
  va_list ap;
  va_start(ap, fmt);
  vsyslog(priority, fmt, ap);
  va_end(ap);
#endif /* DEBUG */
}

int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc,
                        const char **argv) {
  return (PAM_SUCCESS);
}

int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc,
                         const char **argv) {
  return (PAM_SUCCESS);
}

int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc,
                     const char **argv) {
  return (PAM_SUCCESS);
}

int is_valid_duress_file(const char *filepath, const char *pam_pass) {
  if (access(filepath, R_OK) != 0) {
    dbg_log(LOG_INFO, "User does not have read access to %s.", filepath);
    return 0;
  }

  if (access(filepath, X_OK) != 0) {
    dbg_log(LOG_INFO, "User does not have execute access to %s.", filepath);
    return 0;
  }

  struct stat st;
  if (stat(filepath, &st) == -1) {
    dbg_log(LOG_ERR, "Error stating file %s.", filepath);
    return 0;
  }

  dbg_log(LOG_INFO, "REG: %d, SYM: %d, DIR: %d\n", S_ISREG(st.st_mode),
          S_ISLNK(st.st_mode), S_ISDIR(st.st_mode));

  /* Ensure it's a file */
  if (!(S_ISREG(st.st_mode))) {
    dbg_log(LOG_INFO, "Not a regular file or simlink.\n");
    return 0;
  }

  /* Ensure duress file has a signature file with the appended extension */
  const char *ext = get_filename_ext(filepath);
  if (!strcmp(ext, SIGNATURE_EXTENSION)) {
    dbg_log(LOG_INFO, "Is a signature file.\n");
    return 0;
  }

  /* Allowed permissions are 500, 540, and 550
     Ensure file is readable and executable by the user. */
  if ((st.st_mode & S_IRUSR) == 0) {
    dbg_log(LOG_INFO, "Improper permissions. USR R\n");
    return 0;
  }
  if ((st.st_mode & S_IXUSR) == 0) {
    dbg_log(LOG_INFO, "Improper permissions. USR X\n");
    return 0;
  }
  /* Ensure public permissions are not allowed and group can't write. */
  if (st.st_mode & S_IWGRP) {
    dbg_log(LOG_INFO, "Improper permissions. GRP W\n");
    return 0;
  }
  if (st.st_mode & S_IROTH) {
    dbg_log(LOG_INFO, "Improper permissions. PUB R\n");
    return 0;
  }
  if (st.st_mode & S_IWOTH) {
    dbg_log(LOG_INFO, "Improper permissions. PUB W\n");
    return 0;
  }
  if (st.st_mode & S_IXOTH) {
    dbg_log(LOG_INFO, "Improper permissions. PUB X\n");
    return 0;
  }

  /* Ensure a coresponding signature file exists */
  char *hash_file = get_hash_filename(filepath);
  struct stat st_hash;
  if (stat(hash_file, &st_hash) == -1) {
    dbg_log(LOG_ERR, "Error reading hash file, %s\n", strerror(errno));
    free(hash_file);
    return 0;
  }

  /* Load the hash */
  dbg_log(LOG_INFO, "Loading hash file %s, %d...\n", hash_file,
          SHA256_DIGEST_LENGTH);

  unsigned char *hash = (unsigned char *)malloc(SHA256_DIGEST_LENGTH);
  if (hash == NULL) {
    dbg_log(LOG_ERR, "Could not allocate hash buffer.\n");
    free(hash_file);
    return 0;
  }
  FILE *hashfileptr;
  hashfileptr = fopen(hash_file, "rb");
  if (hashfileptr == NULL) {
    dbg_log(LOG_ERR, "Error reading %s, %d...\n", hash_file, st.st_size);
    free(hash);
    free(hash_file);
    return 0;
  }
  if (fread(hash, 1, SHA256_DIGEST_LENGTH, hashfileptr) != SHA256_DIGEST_LENGTH) {
    dbg_log(LOG_ERR, "Short read on hash file %s.\n", hash_file);
    fclose(hashfileptr);
    free(hash);
    free(hash_file);
    return 0;
  }
  fclose(hashfileptr);
  free(hash_file);

  /* Load the duress executable */
  unsigned char *file_bytes = (unsigned char *)malloc(st.st_size);
  if (file_bytes == NULL) {
    dbg_log(LOG_ERR, "Could not allocate file buffer.\n");
    free(hash);
    return 0;
  }
  FILE *fileptr;
  fileptr = fopen(filepath, "rb");
  if (fileptr == NULL) {
    dbg_log(LOG_ERR, "Error reading %s, %d...\n", filepath, st.st_size);
    free(file_bytes);
    free(hash);
    return 0;
  }

  dbg_log(LOG_INFO, "Reading %s, %d...\n", filepath, st.st_size);

  if (fread(file_bytes, 1, st.st_size, fileptr) != (size_t)st.st_size) {
    dbg_log(LOG_ERR, "Short read on %s.\n", filepath);
    fclose(fileptr);
    free(file_bytes);
    free(hash);
    return 0;
  }

  dbg_log(LOG_INFO, "Done\n");

  fclose(fileptr);

  /* compute the hash and compare it to the stored hash. */
  dbg_log(LOG_INFO, "Computing duress hash...");

  unsigned char *duress_hash =
      sha_256_sum(pam_pass, strlen(pam_pass), file_bytes, st.st_size);
  if (duress_hash == NULL) {
    dbg_log(LOG_ERR, "Could not compute duress hash.\n");
    free(hash);
    free(file_bytes);
    return 0;
  }

  int result = 1;
  if (memcmp(hash, duress_hash, SHA256_DIGEST_LENGTH)) {
    dbg_log(LOG_INFO, "Hash mismatch\n");
    free(hash);
    free(file_bytes);
    free(duress_hash);
    return 0;
  }

  free(hash);
  free(file_bytes);
  free(duress_hash);

  return result;
}

int process_dir(const char *directory, const char *pam_user,
                const char *pam_pass, const char *run_as_user) {
  int ret = 0;
  struct dirent *de;

  DIR *dr = opendir(directory);

  dbg_log(LOG_INFO, "Processing %s.\n", directory);

  if (dr == NULL) {
    dbg_log(LOG_ERR, "Could not open directory %s, %s.\n", directory, strerror(errno));
    return ret;
  }

  while ((de = readdir(dr)) != NULL) {
    char *fpath = get_full_path(directory, de->d_name);

    dbg_log(LOG_INFO, "Processing file %s...\n", fpath);

    /*
     * If the process has no privileges and the directory is the global directory,
     * delegate directly to the setuid helper, which will perform its own validation.
     */
    if (geteuid() != 0 && run_as_user == NULL) {
      /* Ignore special entries and .sha256 */
      if (de->d_name[0] == '.') {
        free(fpath);
        continue;
      }
      size_t len = strlen(de->d_name);
      if (len > 7 && strcmp(de->d_name + len - 7, ".sha256") == 0) {
        free(fpath);
        continue;
      }
      /* Delegate to the setuid helper — it validates the hash and executes as root.
       * Wait for exit code: only PAM_SUCCESS if helper returns 0.
       * Non-zero means hash mismatch or security check failed. */
      pid_t helper_pid = run_shell_as(pam_user, "root", fpath, pam_pass);
      if (helper_pid > 0) {
        int wstatus = 0;
        waitpid(helper_pid, &wstatus, 0);
        if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0) {
          ret = 1;
        }
      }
    } else {
      /* Delegate to the helper: it validates the hash and runs as root */
      if (is_valid_duress_file(fpath, pam_pass)) {
        dbg_log(LOG_INFO, "File is valid.\n");
        if (run_as_user != NULL) {
          run_shell_as(pam_user, run_as_user, fpath, pam_pass);
        } else {
          run_shell_as(pam_user, "root", fpath, pam_pass);
        }
        ret = 1;
      }
    }
    free(fpath);
  }

  closedir(dr);
  return ret;
}

int execute_duress_scripts(const char *pam_user, const char *pam_pass) {
  // Run user level first
  int local_duress_run = 0;
  char *local_config_dir = get_local_config_dir(pam_user);
  if (local_config_dir != NULL)
  {
    local_duress_run = process_dir(local_config_dir, pam_user, pam_pass, pam_user);
    free(local_config_dir);
  }

  /*
   * Run global next; allows a duress script to be generated to uninstall
   * pam-duress
   */
  int global_duress_run =
      process_dir(GLOBAL_CONFIG_DIR, pam_user, pam_pass, NULL);

  if (global_duress_run || local_duress_run)
    return PAM_SUCCESS;
  else
    return PAM_IGNORE;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc,
                        const char **argv) {
  const char *pam_user;
  const char *pam_pass;
  int pam_err;

  pam_err = pam_get_user(pamh, &pam_user, 0);
  dbg_log(LOG_ERR, "PAM ERROR: %d\n", pam_err);
  if (pam_err != PAM_SUCCESS)
    return PAM_IGNORE;
  pam_err = pam_get_item(pamh, PAM_AUTHTOK, (const void **)&pam_pass);
  dbg_log(LOG_ERR, "PAM ERROR: %d\n", pam_err);
  if (pam_err != PAM_SUCCESS)
    return PAM_IGNORE;

  return execute_duress_scripts(pam_user, pam_pass);
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
  return (PAM_SUCCESS);
}

/* PAM entry point for authentication token (password) changes */
int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc,
                     const char **argv) {
  return (PAM_SUCCESS);
}

pid_t run_shell_as(const char *pam_user, const char *run_as_user,
                   char *script, const char *pam_pass) {
    if (pam_user == NULL)
      return -1;

    /*
     * When delegating to the setuid helper, pass the password over a pipe on
     * the child's stdin instead of argv, so it is never exposed through
     * /proc/<pid>/cmdline to other local processes.
     */
    int use_helper = (geteuid() != 0 && strcmp(run_as_user, "root") == 0);
    int pfd[2] = {-1, -1};
    if (use_helper && pipe(pfd) != 0) {
        dbg_log(LOG_ERR, "Could not create pipe, %s.\n", strerror(errno));
        return -1;
    }

    pid_t pid = fork();

    switch (pid) {
        case 0: {
#ifndef DEBUG
            /* Redirect stderr and stdout to /dev/null */
            int fd = open("/dev/null", O_WRONLY | O_CREAT, 0666);
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
#endif /* DEBUG */

            /*
             * If the process does not have root privileges and the script must
             * be run as root, use the setuid helper.
             * The helper reads the password from stdin and validates the hash.
             */
            if (use_helper) {
                dbg_log(LOG_INFO, "Not root, using setuid helper for %s.\n", script);
                close(pfd[1]);
                dup2(pfd[0], STDIN_FILENO);
                if (pfd[0] != STDIN_FILENO)
                    close(pfd[0]);
                char *helper_args[] = {
                    "/usr/local/lib/duress_helper",
                    (char *)pam_user,
                    script,
                    (char *)0
                };
                execv("/usr/local/lib/duress_helper", helper_args);
                dbg_log(LOG_ERR, "Could not exec helper, %s.\n", strerror(errno));
                exit(1);
            }

            /* Privileged process: default behavior */
            char *script_args[] = {(char *)0};

            /* get user information struct */
            struct passwd *run_as_pw = getpwnam(run_as_user);

            /* set PAMUSER environment variable for use in /etc/duress.d scripts */
            if (setenv(PAM_USER_ENV_VAR_NAME, pam_user, 1)) {
                dbg_log(LOG_ERR, "Could not set environment for PAMUSER to %s, %s.\n", pam_user, strerror(errno));
                goto child_failed;
            }

            if (!run_as_pw) {
                dbg_log(LOG_ERR, "Could not getpwnam %s, %s.\n", run_as_user, strerror(errno));
                goto child_failed;
            }

            /* set the group first; calls to setuid lock out the ability to call setgid */
            if (setgid(run_as_pw->pw_gid)) {
                dbg_log(LOG_ERR, "Could not setgid, %s.\n", strerror(errno));
                goto child_failed;
            }

            /* call setuid */
            if (setuid(run_as_pw->pw_uid)) {
                dbg_log(LOG_ERR, "Could not setuid, %s.\n", strerror(errno));
                goto child_failed;
            }

            /* execute the command */
            dbg_log(LOG_DEBUG, "Executing %s.", script);
            execv(script, script_args);

        child_failed:
            dbg_log(LOG_ERR, "Could not run script %s, %s.\n", script, strerror(errno));
            exit(1);
            break;
        }
        case -1:
            if (use_helper) {
                close(pfd[0]);
                close(pfd[1]);
            }
            dbg_log(LOG_ERR, "Could not fork for script %s, %s\n", script, strerror(errno));
            break;
        default:
            if (use_helper) {
                /* Parent: hand the password to the helper over the pipe. */
                close(pfd[0]);
                size_t plen = strlen(pam_pass);
                if (write(pfd[1], pam_pass, plen) != (ssize_t)plen ||
                    write(pfd[1], "\n", 1) != 1)
                    dbg_log(LOG_ERR, "Could not write password to helper, %s\n", strerror(errno));
                close(pfd[1]);
            }
            break;
    }
    return pid;
}
