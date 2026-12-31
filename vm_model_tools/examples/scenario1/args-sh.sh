#!/bin/bash

#########################################################################################
# args-sh.sh shell argument processing 
#########################################################################################

ARG_SIZE="$#"
arg_string=$*

if [[ $ARG_SIZE -eq 1  && ! -e "$SCRIPT_DIR"  ]]; then
  SCRIPT_DIR="$arg_string"
else
  SCRIPT_DIR="."
fi

source "$SCRIPT_DIR/arg-processing.inc"

# ------------------------------------------------------------------------------------------


# This script will print the above options if called with -print as first argument.
#echo "Start"

if [[ $1 = "-print" ]]; then
	print-options
else
	process-args
	print-variables
fi

