#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tree_sitter/api.h>

#define MAX_SOURCE 65536
#define MAX_NODES 2048
#define MAX_DEPTH 96

/* The protocol contains grammar metadata and offsets, never token text. */
static void string(const char *value) {
    putchar('"');
    if (value) {
        for (const unsigned char *p = (const unsigned char *) value; *p; ++p) {
            if (*p == '"' || *p == '\\') putchar('\\');
            if (*p < 32) printf("\\u%04x", *p);
            else putchar(*p);
        }
    }
    putchar('"');
}

static bool emit(TSNode node, const char *field, int parent, unsigned depth, unsigned *count) {
    if (depth >= MAX_DEPTH) return false;
    const bool named = ts_node_is_named(node);
    const bool error = ts_node_is_error(node);
    const bool missing = ts_node_is_missing(node);
    if (named || error || missing) {
        if (*count == MAX_NODES) return false;
        if (*count != 0) putchar(',');
        printf("[%d,%u,%u,", parent, ts_node_start_byte(node), ts_node_end_byte(node));
        string(ts_node_type(node));
        putchar(',');
        string(field);
        printf(",%s,%s]", error ? "true" : "false", missing ? "true" : "false");
        parent = (int) (*count)++;
    }

    TSTreeCursor cursor = ts_tree_cursor_new(node);
    bool complete = true;
    if (ts_tree_cursor_goto_first_child(&cursor)) {
        do {
            complete = emit(ts_tree_cursor_current_node(&cursor),
                ts_tree_cursor_current_field_name(&cursor), parent, depth + 1, count);
        } while (complete && ts_tree_cursor_goto_next_sibling(&cursor));
    }
    ts_tree_cursor_delete(&cursor);
    return complete;
}

int main(int argc, char **argv) {
    if (argc != 4 || strncmp(argv[2], "tree_sitter_", 12) != 0) return 2;
    FILE *input = fopen(argv[3], "rb");
    if (!input) return 2;
    char source[MAX_SOURCE + 1];
    size_t length = fread(source, 1, sizeof(source), input);
    bool readable = !ferror(input) && length <= MAX_SOURCE;
    fclose(input);
    if (!readable) return 2;

    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) return 2;
    const TSLanguage *(*language_fn)(void) = dlsym(library, argv[2]);
    TSParser *parser = ts_parser_new();
    const TSLanguage *language = language_fn ? language_fn() : NULL;
    TSTree *tree = NULL;
    if (language && ts_parser_set_language(parser, language)) {
        tree = ts_parser_parse_string(parser, NULL, source, (uint32_t) length);
    }
    if (tree) {
        TSNode root = ts_tree_root_node(tree);
        unsigned count = 0;
        fputs("{\"nodes\":[", stdout);
        const bool complete = emit(root, NULL, -1, 0, &count);
        printf("],\"complete\":%s,\"hasErrors\":%s}\n",
            complete ? "true" : "false", ts_node_has_error(root) ? "true" : "false");
        ts_tree_delete(tree);
    }
    ts_parser_delete(parser);
    dlclose(library);
    return tree ? 0 : 2;
}
