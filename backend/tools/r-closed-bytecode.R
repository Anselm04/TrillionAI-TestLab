options(warn = 2)
tryCatch({
  src <- parse("fixture.R", keep.source = TRUE)
  tokens <- utils::getParseData(src)
  sym <- tokens[tokens$token %in% c("SYMBOL","SYMBOL_FORMALS","SYMBOL_FUNCTION_CALL"),]
  sym <- sym[order(sym$line1,sym$col1),]
  cat("BEGIN\n")
  for(i in seq_len(nrow(sym))) {
    t <- sym[i,]
    cat("TOKEN",t$token,t$text,t$line1,t$col1,t$line2,t$col2,sep="\t");cat("\n")
  }
  const <- tokens[tokens$token %in% c("NUM_CONST","STR_CONST"),]
  const <- const[order(const$line1,const$col1),]
  for(i in seq_len(nrow(const))) {t <- const[i,];cat("LITERAL_TOKEN",t$token,t$text,t$line1,t$col1,t$line2,t$col2,sep="\t");cat("\n")}
  e <- new.env(parent = baseenv())
  known <- list()
  valid_expr <- function(x, locals, known, owner) {
    if(is.atomic(x) && typeof(x) %in% c("integer","double","logical","character") && length(x)==1L) {cat("LITERAL_TYPE",owner,typeof(x),sep="\t");cat("\n");return(invisible(NULL))}
    if(is.symbol(x)) return(invisible(NULL))
    stopifnot(is.call(x))
    op <- as.character(x[[1L]])
    if(op %in% c("+","-")) {
      stopifnot(length(x)==3L)
    } else {
      stopifnot(op %in% names(known), length(x)-1L==known[[op]])
    }
    for(i in seq.int(2L,length(x))) valid_expr(x[[i]],locals,known,owner)
  }
  extract <- function(dis, owner) {
    stopifnot(is.list(dis), length(dis)==3L, identical(dis[[1L]],as.name(".Code")))
    code <- dis[[2L]]; pool <- dis[[3L]]
    for(i in seq_along(code)) {
      if(!is.symbol(code[[i]])) next
      op <- as.character(code[[i]])
      if(op %in% c("GETVAR.OP","SETVAR.OP","GETFUN.OP")) {
        stopifnot(i<length(code), is.integer(code[[i+1L]]),length(code[[i+1L]])==1L)
        index <- code[[i+1L]]+1L
        stopifnot(index>=1L,index<=length(pool),is.symbol(pool[[index]]))
        cat("BC",owner,op,as.character(pool[[index]]),sep="\t");cat("\n")
      }
    }
    for(x in pool) if(is.list(x)&&length(x)==3L&&identical(x[[1L]],as.name(".Code"))) extract(x,owner)
  }
  for(z in src) {
    stopifnot(is.call(z), length(z)==3L, identical(z[[1L]],as.name("<-")),is.symbol(z[[2L]]))
    owner <- as.character(z[[2L]])
    stopifnot(!owner %in% names(known))
    fexpr <- z[[3L]]
    stopifnot(is.call(fexpr),identical(fexpr[[1L]],as.name("function")),is.pairlist(fexpr[[2L]]))
    args <- names(fexpr[[2L]])
    stopifnot(length(args)>=1L,length(args)<=4L,all(nzchar(args)),length(unique(args))==length(args))
    body <- fexpr[[3L]]
    stopifnot(is.call(body),identical(body[[1L]],as.name("{")),length(body)%in%c(2L,3L))
    locals <- args
    if(length(body)==3L) {
      local <- body[[2L]]
      stopifnot(is.call(local),length(local)==3L,identical(local[[1L]],as.name("<-")),is.symbol(local[[2L]]))
      valid_expr(local[[3L]],locals,known,owner)
      localName <- as.character(local[[2L]])
      stopifnot(!localName %in% locals)
      locals <- c(locals,localName)
    }
    valid_expr(body[[length(body)]],locals,known,owner)
    f <- eval(fexpr,e) # admitted function expression creates closure; body is never invoked
    stopifnot(is.function(f),identical(names(formals(f)),args))
    assign(owner,f,envir=e)
    cat("FUNCTION",owner,length(args),sep="\t");cat("\n")
    globals <- codetools::findGlobals(f,merge=FALSE)
    for(v in globals$variables) {cat("FREE",owner,v,sep="\t");cat("\n")}
    for(g in setdiff(globals$functions,c("{","<-","+","-"))) {
      stopifnot(g %in% names(known))
      cat("GLOBALCALL",owner,g,sep="\t");cat("\n")
    }
    if(length(globals$variables)==0L) {
      junk <- utils::capture.output(dis <- compiler::disassemble(compiler::cmpfun(f,options=list(optimize=2))))
      extract(dis,owner)
    }
    known[[owner]] <- length(args)
  }
  cat("END\n")
}, error=function(e){cat("UNCONFIRMED\n");quit(save="no",status=1L,runLast=FALSE)})
