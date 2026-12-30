/* The profiles at run time (stage X6c): ctl set_strategy with "profile" and
 * ctl reload of the --ext-profile files, over the extension control hook the
 * engine calls — the same code the control socket reaches, with no NFQUEUE. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "args.h"
#include "engine_int.h"
#include "ext_opt.h"
#include "json.h"
#include "test.h"
#include "util.h"

#if GENEVA_EXT
#  include "ext/ext.h"

static int r_verdict(eng_worker *w, const void *pctx, int accept, const uint8_t *data, size_t len)
{
    (void)w, (void)pctx, (void)accept, (void)data, (void)len;
    return 0;
}

static int r_inject(eng_worker *w, const void *pctx, const uint8_t *data, size_t len)
{
    (void)w, (void)pctx, (void)data, (void)len;
    return 0;
}

static const backend rbe = {
    "fake", sizeof(uint32_t), NULL, NULL, NULL, NULL, NULL, r_verdict, r_inject, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    0,
};

/* A file next to the binary: the test runs from the repository's root.
 * A handful of buffers: callers keep the returned path while they make
 * another one. */
static const char *rt_file(const char *name, const char *text)
{
    static char paths[4][128];
    static int k;
    char *path = paths[k++ & 3];
    FILE *f;
    snprintf(path, 128, "geneva-test-rt-%d-%s", (int)plat_getpid(), name);
    f = fopen(path, "wb");
    if (!f)
        return NULL;
    fputs(text, f);
    fclose(f);
    return path;
}

static void remove_file(const char *path)
{
    if (path)
        remove(path);
}

/* ext_parse_args + the hooks: profiles from ARGV, the engine around them;
 * nw > 1: the threaded workers (e.threaded is latched by engine_workers_init,
 * as engine_run sets it before the init) */
static int setup_argv(const char **argv, int argc, unsigned nw, engine *e, engine_opts *o, sbuf *err)
{
    static const optdef defs[] = {{"strategy", 's', 1, "S", ""}, {"server-port", 'p', 1, "P", ""},
                                 EXT_OPT, EXT_PROFILE_OPTS, {NULL, 0, 0, NULL, NULL}};
    char aerr[128];
    args_t a;
    ext_reset();
    if (args_parse(&a, argc, (char **)argv, defs, aerr, sizeof(aerr)) < 0)
        return -1;
    if (ext_parse_args(&a, "test") < 0) {
        args_free(&a);
        return -1;
    }
    args_free(&a);
    engine_opts_default(o);
    o->ext = ext_engine_hooks();
    memset(e, 0, sizeof(*e));
    e->o = o;
    e->be = &rbe;
    plat_mutex_init(&e->lock);
    e->st = strategy_parse("\\/", err);
    e->threaded = nw > 1;
    if (!e->st || engine_workers_init(e, nw, err) < 0)
        return -1;
    return 0;
}

/* profiles from FILE (NULL: none), the engine around them */
static int setup(const char *file, engine *e, engine_opts *o, sbuf *err)
{
    const char *argv[6];
    int argc = 0;
    argv[argc++] = "-p";
    argv[argc++] = "1-65535";
    argv[argc++] = "--ext";
    if (file) {
        argv[argc++] = "--ext-profile";
        argv[argc++] = file;
    }
    argv[argc] = NULL;
    return setup_argv(argv, argc, 1, e, o, err);
}

/* the same, with the threaded workers (--ext-workers nw): the profile
 * strategies are the workers' own copies */
static int setup_threaded(const char *file, unsigned nw, engine *e, engine_opts *o, sbuf *err)
{
    const char *argv[6];
    int argc = 0;
    argv[argc++] = "-p";
    argv[argc++] = "1-65535";
    argv[argc++] = "--ext";
    if (file) {
        argv[argc++] = "--ext-profile";
        argv[argc++] = file;
    }
    argv[argc] = NULL;
    return setup_argv(argv, argc, nw, e, o, err);
}

/* the same, with a --new segment: a profile made on the command line (ST,
 * a port of its own) before the file's */
static int setup_new(const char *file, const char *st, engine *e, engine_opts *o, sbuf *err)
{
    const char *argv[11];
    int argc = 0;
    argv[argc++] = "-p";
    argv[argc++] = "1-65535";
    argv[argc++] = "--ext";
    argv[argc++] = "--new";
    argv[argc++] = "-s";
    argv[argc++] = st;
    argv[argc++] = "--filter-tcp";
    argv[argc++] = "444";
    argv[argc++] = "--ext-profile";
    argv[argc++] = file;
    argv[argc] = NULL;
    return setup_argv(argv, argc, 1, e, o, err);
}

/* a TCP packet of client 10.0.0.1:40000 to server 10.0.0.2:port with a
 * payload (PSH|ACK) */
static void rt_put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8), p[1] = (uint8_t)v; }
static void rt_put32(uint8_t *p, uint32_t v) { rt_put16(p, v >> 16), rt_put16(p + 2, v & 0xffff); }

static void rt_pkt(engine *e, unsigned k, unsigned port, const char *d)
{
    static const char req[] = "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    uint8_t b[128];
    uint8_t *t = b + 20;
    uint32_t id = k;
    size_t dl = strlen(d ? d : req);
    memset(b, 0, 40);
    b[0] = 0x45;
    rt_put16(b + 2, (unsigned)(40 + dl));
    b[8] = 64;
    b[9] = 6;
    b[12] = 10, b[15] = 1;
    b[16] = 10, b[19] = 2;
    rt_put16(t, 40000);
    rt_put16(t + 2, port);
    rt_put32(t + 4, 1001);
    rt_put32(t + 8, 5001);
    t[12] = 5 << 4;
    t[13] = 0x18;
    rt_put16(t + 14, 64000);
    memcpy(t + 20, d ? d : req, dl);
    engine_packet(&e->w[k], b, 40 + dl, DIR_OUT, &id);
}

static void teardown(engine *e)
{
    engine_workers_free(e);
    strategy_free(e->st);
    plat_mutex_destroy(&e->lock);
    ext_reset();
}

/* One control command, its answer in out (NULL: none); rctl: ctl is a type */
static int rctl(engine *e, const char *cmd, const char *req_json, sbuf *out, sbuf *err)
{
    json_val *req = req_json ? json_parse(req_json, NULL) : NULL;
    jw w;
    int r;
    sb_init(out);
    jw_init(&w, out);
    jw_obj(&w);
    sb_init(err);
    r = e->o->ext->control(e, cmd, req, &w, err);
    jw_obj_end(&w);
    json_free(req);
    return r;
}

/* The same without an answer buffer: SIGHUP calls the hook this way */
static int rctl_quiet(engine *e, const char *cmd, sbuf *err)
{
    sb_init(err);
    return e->o->ext->control(e, cmd, NULL, NULL, err);
}

static const char *PROFILES = "[profile one]\n"
                              "filter-tcp = 443\n"
                              "strategy = [TCP:flags:PA]-drop-| \\/\n"
                              "\n"
                              "[profile two]\n"
                              "filter-tcp = 80\n"
                              "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n";

/* one with the tuner's arms (no strategy of its own), two plain */
static const char *PROFILES_ARMS = "[profile one]\n"
                                   "filter-tcp = 443\n"
                                   "ext-arm = \\/\n"
                                   "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                   "\n"
                                   "[profile two]\n"
                                   "filter-tcp = 80\n"
                                   "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n";

/* the same, with the tuner's own arguments */
static const char *PROFILES_ARMS_TUNE = "[profile one]\n"
                                        "filter-tcp = 443\n"
                                        "ext-arm = \\/\n"
                                        "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                        "ext-tune = rr:fails=5\n"
                                        "\n"
                                        "[profile two]\n"
                                        "filter-tcp = 80\n"
                                        "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n";

TEST(rt_status_lists_profiles)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles.ini", PROFILES);
    t_current = "profiles: ext_status lists them";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    CHECK_INT(rctl(&e, "ext_status", NULL, &out, &err), 1);
    CHECK(strstr(out.data, "\"profiles\":[") != NULL);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\"") != NULL);
    CHECK(strstr(out.data, "\"profile_n\":2,\"profile\":\"two\"") != NULL);
    CHECK(strstr(out.data, "\"tcp\":\"443\"") != NULL);
    CHECK(strstr(out.data, "\"tcp\":\"80\"") != NULL);
    CHECK(strstr(out.data, "[TCP:flags:PA]-drop-| \\\\/") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_set_strategy_by_profile)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-set.ini", PROFILES);
    t_current = "profiles: set_strategy profile=NAME";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* the command's own strategy first: without "profile" the extension is
     * not ours (the engine keeps its path) */
    CHECK_INT(rctl(&e, "set_strategy", "{\"strategy\":\"\\\\/\"}", &out, &err), 0);
    sb_free(&out);
    sb_free(&err);
    /* a profile's */
    CHECK_INT(rctl(&e, "set_strategy",
                  "{\"profile\":\"one\",\"strategy\":\"[TCP:flags:PA]-fragment{tcp:34:True:17}-| \\\\/\"}", &out,
                  &err), 1);
    CHECK(strstr(out.data, "\"profile\":\"one\"") != NULL);
    CHECK(strstr(out.data, "\"profile_n\":1") != NULL);
    CHECK(strstr(out.data, "fragment{tcp:34:True:17}") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* the status shows it */
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\",\"strategy\":\"[TCP:flags:PA]-fragment") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* a broken strategy: refused, the current stays */
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"two\",\"strategy\":\"[TCP:flags:S]-nope-| \\\\/\"}", &out,
                  &err), -1);
    CHECK(strstr(err.data, "profile 2 (two):") != NULL);
    sb_free(&out);
    sb_free(&err);
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile\":\"two\",\"strategy\":\"[TCP:flags:PA]-fragment{tcp:34:True:17}") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* no such profile */
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"nope\",\"strategy\":\"\\\\/\"}", &out, &err), -1);
    CHECK_STR(err.data, "no profile \"nope\"");
    sb_free(&out);
    sb_free(&err);
    /* a profile needs a strategy */
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"one\"}", &out, &err), -1);
    CHECK_STR(err.data, "set_strategy with \"profile\" needs \"strategy\" or \"strategy_file\"");
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_set_strategy_from_file)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-sf.ini", PROFILES);
    const char *s = rt_file("strategy.txt", "[TCP:flags:PA]-drop-| \\/\n");
    t_current = "profiles: set_strategy profile= from strategy_file";
    if (!f || !s || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        remove_file(s);
        return;
    }
    {
        char req[512];
        snprintf(req, sizeof(req), "{\"profile\":\"two\",\"strategy_file\":\"%s\"}", s);
        CHECK_INT(rctl(&e, "set_strategy", req, &out, &err), 1);
    }
    CHECK(strstr(out.data, "\"profile\":\"two\"") != NULL);
    CHECK(strstr(out.data, "[TCP:flags:PA]-drop-| \\\\/") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
    remove_file(s);
}

TEST(rt_set_strategy_refuses_wrong_types)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-types.ini", PROFILES);
    t_current = "profiles: set_strategy refuses a \"profile\" and a \"strategy_file\" of the wrong type";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    CHECK_INT(rctl(&e, "set_strategy", "{\"strategy\":\"\\\\/\",\"profile\":1}", &out, &err), -1);
    CHECK_STR(err.data, "\"profile\" must be a string");
    sb_free(&out);
    sb_free(&err);
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"one\",\"strategy_file\":1}", &out, &err), -1);
    CHECK_STR(err.data, "\"strategy_file\" must be a string");
    sb_free(&out);
    sb_free(&err);
    /* a "strategy" of the wrong type, alone or next to a good
     * "strategy_file": the type error is the answer, not "pick one" */
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"one\",\"strategy\":42}", &out, &err), -1);
    CHECK_STR(err.data, "\"strategy\" must be a string");
    sb_free(&out);
    sb_free(&err);
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"one\",\"strategy\":42,\"strategy_file\":\"/no/path\"}",
                   &out, &err), -1);
    CHECK_STR(err.data, "\"strategy\" must be a string");
    sb_free(&out);
    sb_free(&err);
    /* both ways of giving the strategy: refused, not guessed */
    CHECK_INT(rctl(&e, "set_strategy", "{\"profile\":\"one\",\"strategy\":\"\\\\/\",\"strategy_file\":\"/no/path\"}",
                   &out, &err), -1);
    CHECK_STR(err.data, "\"strategy\" and \"strategy_file\" together: pick one");
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_in_place)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-reload.ini", PROFILES);
    t_current = "profiles: reload reads the file again";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* the file changes: the same two profiles, another strategy of one */
    f = rt_file("profiles-reload.ini", "[profile one]\n"
                                          "filter-tcp = 443\n"
                                          "strategy = [TCP:flags:PA]-fragment{tcp:-1:True}-| \\/\n"
                                          "\n"
                                          "[profile two]\n"
                                          "filter-tcp = 80\n"
                                          "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 1);
    CHECK(strstr(out.data, "\"profiles\":2") != NULL);
    sb_free(&out);
    sb_free(&err);
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile\":\"one\",\"strategy\":\"[TCP:flags:PA]-fragment{tcp:-1:True}") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_refuses_a_new_set)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-changed.ini", PROFILES);
    t_current = "profiles: reload refuses a set that changed";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    f = rt_file("profiles-changed.ini", "[profile one]\n"
                                           "filter-tcp = 443\n"
                                           "strategy = [TCP:flags:PA]-drop-| \\/\n"
                                           "\n"
                                           "[profile renamed]\n"
                                           "filter-tcp = 80\n"
                                           "strategy = [TCP:flags:PA]-drop-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    CHECK_STR(err.data, "the profiles changed (a name or their order): restart to apply");
    sb_free(&out);
    sb_free(&err);
    /* and the current ones are untouched */
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile\":\"two\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_refuses_changed_filters)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-filters.ini", PROFILES);
    t_current = "profiles: reload refuses changed filters";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* the same two profiles, a new port of one: the rules would not follow */
    f = rt_file("profiles-filters.ini", "[profile one]\n"
                                        "filter-tcp = 444\n"
                                        "strategy = [TCP:flags:PA]-drop-| \\/\n"
                                        "\n"
                                        "[profile two]\n"
                                        "filter-tcp = 80\n"
                                        "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    CHECK(strstr(err.data, "its filters changed (ports, L3, L7, mark, SSID or the autolist): restart to apply") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* the current port is still 443 */
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"tcp\":\"443\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_without_an_answer)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-quiet.ini", PROFILES);
    t_current = "profiles: reload without an answer buffer (SIGHUP)";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    f = rt_file("profiles-quiet.ini", "[profile one]\n"
                                       "filter-tcp = 443\n"
                                       "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n"
                                       "\n"
                                       "[profile two]\n"
                                       "filter-tcp = 80\n"
                                       "strategy = [TCP:flags:PA]-drop-| \\/\n");
    CHECK_INT(rctl_quiet(&e, "reload", &err), 1);
    CHECK(!err.data || !*err.data);
    sb_free(&err);
    /* the new strategy of profile one is live */
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "fragment{tcp:34:True:17}") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* and the refusal needs no answer buffer either */
    f = rt_file("profiles-quiet.ini", "[profile one]\n"
                                       "filter-tcp = 444\n"
                                       "strategy = [TCP:flags:PA]-drop-| \\/\n"
                                       "\n"
                                       "[profile two]\n"
                                       "filter-tcp = 80\n"
                                       "strategy = [TCP:flags:PA]-drop-| \\/\n");
    CHECK_INT(rctl_quiet(&e, "reload", &err), -1);
    CHECK(strstr(err.data, "its filters changed") != NULL);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_tune_in_place)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-tune-inplace.ini", PROFILES_ARMS);
    t_current = "profiles: reload keeps the arms, reads the rest again";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* the file changes: the arms of one stay, two's strategy is new */
    f = rt_file("profiles-tune-inplace.ini", "[profile one]\n"
                                             "filter-tcp = 443\n"
                                             "ext-arm = \\/\n"
                                             "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                             "\n"
                                             "[profile two]\n"
                                             "filter-tcp = 80\n"
                                             "strategy = [TCP:flags:PA]-duplicate-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 1);
    sb_free(&out);
    sb_free(&err);
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\",\"strategy\":\"the tuner's arms\"") != NULL);
    CHECK(strstr(out.data, "\"arms\":2") != NULL);
    CHECK(strstr(out.data, "\"profile_n\":2,\"profile\":\"two\",\"strategy\":\"[TCP:flags:PA]-duplicate-| \\\\/\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_refuses_added_arms)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-add-arms.ini", PROFILES);
    t_current = "profiles: reload refuses --ext-arm added to a plain profile";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* one becomes the tuner's: its arms are the workers', not the file's */
    f = rt_file("profiles-add-arms.ini", "[profile one]\n"
                                         "filter-tcp = 443\n"
                                         "ext-arm = \\/\n"
                                         "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                         "\n"
                                         "[profile two]\n"
                                         "filter-tcp = 80\n"
                                         "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    CHECK(strstr(err.data, "profile 1 (one): its arms changed (--ext-arm, --ext-tune): restart to apply") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* one is still the strategy it was (not a dead profile) */
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\",\"strategy\":\"[TCP:flags:PA]-drop-| \\\\/\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_refuses_removed_arms)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-del-arms.ini", PROFILES_ARMS);
    t_current = "profiles: reload refuses the arms taken from a tune profile";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* one becomes plain: the workers would keep turning its old arms */
    f = rt_file("profiles-del-arms.ini", "[profile one]\n"
                                         "filter-tcp = 443\n"
                                         "strategy = [TCP:flags:PA]-drop-| \\/\n"
                                         "\n"
                                         "[profile two]\n"
                                         "filter-tcp = 80\n"
                                         "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    CHECK(strstr(err.data, "profile 1 (one): its arms changed (--ext-arm, --ext-tune): restart to apply") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* one is still the tuner's */
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\",\"strategy\":\"the tuner's arms\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_refuses_changed_arms)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-ch-arms.ini", PROFILES_ARMS);
    t_current = "profiles: reload refuses the arms of a tune profile changed";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* one's second arm is another one: the workers keep the old */
    f = rt_file("profiles-ch-arms.ini", "[profile one]\n"
                                       "filter-tcp = 443\n"
                                       "ext-arm = \\/\n"
                                       "ext-arm = [TCP:flags:PA]-duplicate-| \\/\n"
                                       "\n"
                                       "[profile two]\n"
                                       "filter-tcp = 80\n"
                                       "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    CHECK(strstr(err.data, "profile 1 (one): its arms changed (--ext-arm, --ext-tune): restart to apply") != NULL);
    sb_free(&out);
    sb_free(&err);
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\",\"strategy\":\"the tuner's arms\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_refuses_changed_tune)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-ch-tune.ini", PROFILES_ARMS_TUNE);
    t_current = "profiles: reload refuses the tuner's arguments changed";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* the arms are the same, the tuner turns them another way */
    f = rt_file("profiles-ch-tune.ini", "[profile one]\n"
                                        "filter-tcp = 443\n"
                                        "ext-arm = \\/\n"
                                        "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                        "ext-tune = rr:fails=6\n"
                                        "\n"
                                        "[profile two]\n"
                                        "filter-tcp = 80\n"
                                        "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    CHECK(strstr(err.data, "profile 1 (one): its arms changed (--ext-arm, --ext-tune): restart to apply") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_tune_rr_noop)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-rr-noop.ini", "[profile one]\n"
                                                    "filter-tcp = 443\n"
                                                    "ext-arm = \\/\n"
                                                    "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                                    "ext-tune = rr:fails=3\n"
                                                    "\n"
                                                    "[profile two]\n"
                                                    "filter-tcp = 80\n"
                                                    "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    t_current = "profiles: reload takes a tune edit that changes nothing";
    if (!f || setup(f, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* fails=3 is rr's default: the plain form tunes the same way, only
     * the parse-time marker (rr_args) differs — xtune_same skips it */
    f = rt_file("profiles-rr-noop.ini", "[profile one]\n"
                                        "filter-tcp = 443\n"
                                        "ext-arm = \\/\n"
                                        "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                        "ext-tune = rr\n"
                                        "\n"
                                        "[profile two]\n"
                                        "filter-tcp = 80\n"
                                        "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 1);
    sb_free(&out);
    sb_free(&err);
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":1,\"profile\":\"one\",\"strategy\":\"the tuner's arms\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_new_segment)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-new.ini", PROFILES);
    t_current = "profiles: reload reads the file again with a --new segment";
    if (!f || setup_new(f, "[TCP:flags:PA]-duplicate-| \\/", &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* the --new segment is a profile of its own, before the file's two */
    CHECK_INT(rctl(&e, "ext_status", NULL, &out, &err), 1);
    CHECK(strstr(out.data, "[TCP:flags:PA]-duplicate-| \\\\/") != NULL);
    CHECK(strstr(out.data, "\"profile_n\":2,\"profile\":\"one\"") != NULL);
    sb_free(&out);
    sb_free(&err);
    /* the file changes: the segment must not make the set look new */
    f = rt_file("profiles-new.ini", "[profile one]\n"
                                    "filter-tcp = 443\n"
                                    "strategy = [TCP:flags:PA]-fragment{tcp:-1:True}-| \\/\n"
                                    "\n"
                                    "[profile two]\n"
                                    "filter-tcp = 80\n"
                                    "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 1);
    CHECK(strstr(out.data, "\"profiles\":3") != NULL);
    sb_free(&out);
    sb_free(&err);
    rctl(&e, "ext_status", NULL, &out, &err);
    CHECK(strstr(out.data, "\"profile_n\":2,\"profile\":\"one\",\"strategy\":\"[TCP:flags:PA]-fragment{tcp:-1:True}") != NULL);
    CHECK(strstr(out.data, "[TCP:flags:PA]-duplicate-| \\\\/") != NULL);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
    remove_file(f);
}

TEST(rt_reload_without_profiles)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    t_current = "profiles: reload without --ext-profile is not ours";
    if (setup(NULL, &e, &o, &err) < 0)
        return;
    /* no profile file: the engine's own reload (its --strategy-file) */
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 0);
    sb_free(&out);
    sb_free(&err);
    teardown(&e);
}

/* With the threaded workers (--ext-workers > 1) each has its own copies of
 * the profile strategies: set_strategy and reload install them in every
 * worker, not only in the profiles. */
TEST(rt_threaded_set_strategy)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-threaded.ini", PROFILES);
    t_current = "profiles: threaded workers get the new strategy of set_strategy";
    if (!f || setup_threaded(f, 2, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    /* profile one (443) drops: both workers have their own copy of it */
    rt_pkt(&e, 0, 443, NULL);
    rt_pkt(&e, 1, 443, NULL);
    CHECK_INT(e.w[0].c.dropped, 1);
    CHECK_INT(e.w[1].c.dropped, 1);
    CHECK_INT(e.w[0].c.accepted, 0);
    CHECK_INT(e.w[1].c.accepted, 0);
    /* it changes: the next packet of either worker gets the new one */
    CHECK_INT(rctl(&e, "set_strategy",
                   "{\"profile\":\"one\",\"strategy\":\"[TCP:flags:PA]-fragment{tcp:34:True:17}-| \\\\/\"}", &out,
                   &err), 1);
    sb_free(&out);
    sb_free(&err);
    rt_pkt(&e, 0, 443, NULL);
    rt_pkt(&e, 1, 443, NULL);
    CHECK_INT(e.w[0].c.dropped, 1);
    CHECK_INT(e.w[1].c.dropped, 1);
    CHECK_INT(e.w[0].c.accepted, 1);
    CHECK_INT(e.w[1].c.accepted, 1);
    teardown(&e);
    remove_file(f);
}

TEST(rt_threaded_reload)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-threaded-reload.ini", PROFILES);
    t_current = "profiles: threaded workers get the new strategy of reload";
    if (!f || setup_threaded(f, 2, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    rt_pkt(&e, 0, 443, NULL);
    rt_pkt(&e, 1, 443, NULL);
    CHECK_INT(e.w[0].c.dropped, 1);
    CHECK_INT(e.w[1].c.dropped, 1);
    /* the file changes: one duplicates, two stays */
    f = rt_file("profiles-threaded-reload.ini", "[profile one]\n"
                                                "filter-tcp = 443\n"
                                                "strategy = [TCP:flags:PA]-duplicate-| \\/\n"
                                                "\n"
                                                "[profile two]\n"
                                                "filter-tcp = 80\n"
                                                "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 1);
    sb_free(&out);
    sb_free(&err);
    /* worker 1 sends through its new copy: the captured packet passes, the
     * copy is injected */
    rt_pkt(&e, 1, 443, NULL);
    CHECK_INT(e.w[1].c.dropped, 1);
    CHECK_INT(e.w[1].c.accepted, 1);
    CHECK_INT(e.w[1].c.injected, 1);
    CHECK_INT(e.w[0].c.pkts_out, 1); /* worker 0 did not send */
    /* a refused reload leaves the copies alone */
    f = rt_file("profiles-threaded-reload.ini", "[profile one]\n"
                                                "filter-tcp = 444\n"
                                                "strategy = [TCP:flags:PA]-drop-| \\/\n"
                                                "\n"
                                                "[profile two]\n"
                                                "filter-tcp = 80\n"
                                                "strategy = [TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), -1);
    sb_free(&out);
    sb_free(&err);
    rt_pkt(&e, 1, 443, NULL);
    CHECK_INT(e.w[1].c.dropped, 1);
    CHECK_INT(e.w[1].c.accepted, 2);
    teardown(&e);
    remove_file(f);
}

/* the tuner's profiles have no strategy of their own: with the threaded
 * workers a reload gives them no copies and the plain profiles theirs */
TEST(rt_threaded_tune_reload)
{
    engine e;
    engine_opts o;
    sbuf out, err;
    const char *f = rt_file("profiles-threaded-tune.ini", PROFILES_ARMS);
    t_current = "profiles: threaded reload over a tuner profile and a plain one";
    if (!f || setup_threaded(f, 2, &e, &o, &err) < 0) {
        remove_file(f);
        return;
    }
    f = rt_file("profiles-threaded-tune.ini", "[profile one]\n"
                                              "filter-tcp = 443\n"
                                              "ext-arm = \\/\n"
                                              "ext-arm = [TCP:flags:PA]-drop-| \\/\n"
                                              "\n"
                                              "[profile two]\n"
                                              "filter-tcp = 80\n"
                                              "strategy = [TCP:flags:PA]-drop-| \\/\n");
    CHECK_INT(rctl(&e, "reload", "{}", &out, &err), 1);
    sb_free(&out);
    sb_free(&err);
    /* two (80) drops now on both workers */
    rt_pkt(&e, 0, 80, NULL);
    rt_pkt(&e, 1, 80, NULL);
    CHECK_INT(e.w[0].c.dropped, 1);
    CHECK_INT(e.w[1].c.dropped, 1);
    teardown(&e);
    remove_file(f);
}

void suite_profile_runtime(void)
{
    RUN(rt_status_lists_profiles);
    RUN(rt_set_strategy_by_profile);
    RUN(rt_set_strategy_from_file);
    RUN(rt_set_strategy_refuses_wrong_types);
    RUN(rt_reload_in_place);
    RUN(rt_reload_tune_in_place);
    RUN(rt_reload_refuses_a_new_set);
    RUN(rt_reload_refuses_changed_filters);
    RUN(rt_reload_refuses_added_arms);
    RUN(rt_reload_refuses_removed_arms);
    RUN(rt_reload_refuses_changed_arms);
    RUN(rt_reload_refuses_changed_tune);
    RUN(rt_reload_tune_rr_noop);
    RUN(rt_reload_new_segment);
    RUN(rt_reload_without_an_answer);
    RUN(rt_reload_without_profiles);
    RUN(rt_threaded_set_strategy);
    RUN(rt_threaded_reload);
    RUN(rt_threaded_tune_reload);
}

#else
void suite_profile_runtime(void) {}
#endif
