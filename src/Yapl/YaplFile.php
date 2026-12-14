<?php
/**
  * @author Stefano Moioli
  * @copyright 2021 Stefano Moioli
  * @license https://opensource.org/licenses/Zlib
  */

namespace Smx\Yapl;

use Exception;
use InvalidArgumentException;
use LogicException;
use Smx\Core\InvalidDataException;
use Smx\Utils\Struct;
use stdClass;

abstract class YaplOp {
	const LDCI = 0;
	const LDCS = 1;
	const LDL = 2;
	const LDG = 3;
	const LDA = 4;
	const ADL = 5;
	const ADG = 6;
	const ADA = 7;
	const AAE = 8;
	const AAEW = 9;
	const AME = 10;
	const AMEW = 11;
	const LDI = 12;
	const LDN = 13;
	const LDK = 14;
	const STO = 15;
	const STK = 16;
	const POP = 17;
	const J = 18;
	const BZ = 19;
	const BNE = 20;
	const CALL = 21;
	const RET = 22;
	const MBP = 23;
	const HALT = 24;
	const ADD = 25;
	const SUB = 26;
	const MUL = 27;
	const DIV = 28;
	const MOD = 29;
	const INCL = 30;
	const BAND = 31;
	const BOR = 32;
	const BNOT = 33;
	const LAND = 34;
	const LOR = 35;
	const LNOT = 36;
	const CEQ = 37;
	const CNE = 38;
	const CGT = 39;
	const CGE = 40;
	const CLT = 41;
	const CLE = 42;
	const STRPRI = 43;
	const STRGET = 44;
	const TPLSRC = 45;
	const TPLREAD = 46;
	const CALLD = 47;
}

abstract class YaplFileType {
	/** HTML mixed with YAPL */
	const TPL = 0;
	/** Pure YAPL module */
	const YAPL = 1;
}

class YaplFile {
	private string $filePath;
	private $fh;
	private int $fileSize;
	
	private static ?Struct $hdrT = null;
	private $hdr;
	
	private $stringPool = array();
	private $functions = array();
	private $funcNamesMap = array();

	private bool $loaded = false;
	private int $code_offset;

	private static function init(){
		if(self::$hdrT === null){
			self::$hdrT = new Struct(array(
				'magic' => 'a4',
				'type' => 'N',
				'num_strings' => 'N',
				'num_functions' => 'N',
			));
		}
	}

	private static function unpack(string $def, string $data, int $offset = 0){
		return array_values(\unpack($def, $data, $offset));
	}

	public function __construct(string $filePath){
		self::init();
		
		$this->filePath = $filePath;
		$this->fh = fopen($filePath, 'rb');
		$this->fileSize = filesize($filePath);
		$this->hdr = (self::$hdrT)->fromStream($this->fh);

		if($this->hdr->magic !== 'Yapl'){
			throw new InvalidDataException("Invalid header");
		}
	}

	private function readCstring(){
		$buf = '';
		while(!feof($this->fh)){
			$ch = fgetc($this->fh);
			if($ch == "\x00") break;
			$buf .= $ch;
		}
		return $buf;
	}

	private function readFunctionEntry(){
		$func = new stdClass;
		$func->name = $this->readCstring();
		list($func->code_offset) = self::unpack('N', fread($this->fh, 4));
		return $func;
	}

	public function load(){
		fseek($this->fh, 16);
		for($i=0; $i<$this->hdr->num_strings; $i++){
			$this->stringPool[$i] = $this->readCstring();
		}

		for($i=0; $i<$this->hdr->num_functions; $i++){
			$fn = $this->readFunctionEntry();
			$this->functions[$i] = $fn;
			$this->funcNamesMap[$fn->name] = $i;
		}

		$this->code_offset = ftell($this->fh);
		$this->loaded = true;
	}

	private static function extractOpcode(int $insn){
		return $insn & 0x3F;
	}

	private static function extractOperandSize(int $insn){
		$fpVal = ($insn >> 6) & 3;
		switch($fpVal){
			case 0: return 0;
			case 1: return 1;
			case 2: return 2;
			case 3: return 4;
			default: return 4;
		}
	}

	private static function escapeString(string $s): string {
		$out = str_replace(
			["\\", "\"", "\r", "\n", "\t"],
			["\\\\", "\\\"", "\\r", "\\n", "\\t"],
			$s
		);
		return preg_replace_callback('/[\x00-\x1F\x7F]/', function($m){
			return sprintf('\\x%02x', ord($m[0]));
		}, $out);
	}

	private function dasmBuffer(string $buf, int $pc, $fhOut){
		$bufSz = strlen($buf);
		for($i=0; $i<$bufSz;){
			$pc_offset = $i;
			$cur_pc = $pc + $pc_offset;

			list($insn) = self::unpack('C', $buf[$i++]);
			
			$op = self::extractOpcode($insn);
			$opndSize = self::extractOperandSize($insn);

			$arg = 0;
			if($opndSize > 0){
				switch($opndSize){
					case 1:
						list($arg) = self::unpack('C', $buf[$i]);
						break;
					case 2:
						list($arg) = self::unpack('n', substr($buf, $i, 2));
						break;
					case 4:
						list($arg) = self::unpack('N', substr($buf, $i, 4));
						break;
				}
				$i += $opndSize;
			}

			if($op > YaplOp::CALLD){
				$opHex = dechex($op);
				throw new InvalidDataException("Invalid op 0x{$opHex} ({$op})");
			}

			fwrite($fhOut, "{$cur_pc}: ");
			switch($op){
				// LDCI(imm): push unsigned 32-bit constant integer
				case YaplOp::LDCI: 
					fwrite($fhOut, "LDCI #{$arg}");
					break;
				// LDCS(str_idx): push constant string from string pool
				case YaplOp::LDCS: 
					$str = self::escapeString($this->stringPool[$arg]);
					fwrite($fhOut, "LDCS [{$arg}] // \"{$str}\"");
					break;
				// LDI(): dereference a variable reference (type 4) or node reference (type 5) on top of the stack,
				// replacing it with its value
				case YaplOp::LDI:
					fwrite($fhOut, "LDI");
					break;
				// LDN(op:local_idx): dynamic lookup using locals[idx]:
				// if locals[idx] parses as a base-10 integer n, loads argument n (same as LDA [n]);
				// otherwise looks up and pushes the global variable named by locals[idx]
				case YaplOp::LDN:
					fwrite($fhOut, "LDN [{$arg}]");
					break;
				// LDL(op:local_idx): push value of local variable locals[idx]
				case YaplOp::LDL:
					fwrite($fhOut, "LDL [{$arg}]");
					break;
				// LDG(op:str_idx): push value of global variable by name (also handles magic _FILE, _FRAME, _FUNCTION)
				case YaplOp::LDG:
					$str = self::escapeString($this->stringPool[$arg]);
					fwrite($fhOut, "LDG [{$arg}] // \"{$str}\"");
					break;
				// LDA(op:arg_idx): push value of 0-based function argument arg_idx (past MBP), or "" if out of range
				case YaplOp::LDA:
					fwrite($fhOut, "LDA [{$arg}]");
					break;
				// STO(st:value, st:location): pops location (top), then value (below),
				// and stores value into location
				case YaplOp::STO:
					fwrite($fhOut, "STO");
					break;
				// STK(st:value, st:location): like STO, but pushes the stored value back on the stack
				case YaplOp::STK:
					fwrite($fhOut, "STK");
					break;
				// CNE(st:a, st:b): compare not equal (numeric if both parse as int, else strcmp)
				case YaplOp::CNE:
					fwrite($fhOut, "CNE");
					break;
				// CLT(st:a, st:b): compare less than (numeric if both parse as int; otherwise substring check strstr(b, a) != NULL)
				case YaplOp::CLT:
					fwrite($fhOut, "CLT");
					break;
				// CLE(st:a, st:b): compare less than or equal (numeric if both parse as int; otherwise substring check strstr(b, a) != NULL)
				case YaplOp::CLE:
					fwrite($fhOut, "CLE");
					break;
				// CGE(st:a, st:b): compare greater than or equal (numeric if both parse as int; otherwise substring check strstr(a, b) != NULL)
				case YaplOp::CGE:
					fwrite($fhOut, "CGE");
					break;
				// CGT(st:a, st:b): compare greater than (numeric if both parse as int; otherwise substring check strstr(a, b) != NULL)
				case YaplOp::CGT:
					fwrite($fhOut, "CGT");
					break;
				// CEQ(st:a, st:b): compare equal (numeric if both parse as int, else strcmp)
				case YaplOp::CEQ:
					fwrite($fhOut, "CEQ");
					break;
				// ADA(op:arg_idx): push address/reference of 0-based function argument arg_idx (or empty node if out of range)
				case YaplOp::ADA:
					fwrite($fhOut, "ADA [{$arg}]");
					break;
				// ADL(op:local_idx): push address/reference of local variable locals[idx]
				case YaplOp::ADL: 
					fwrite($fhOut, "ADL [{$arg}]");
					break;
				// ADG(op:str_idx): push address/reference of global variable by name (creating it as "" if missing)
				case YaplOp::ADG:
					$str = self::escapeString($this->stringPool[$arg]);
					fwrite($fhOut, "ADG [{$arg}] // \"{$str}\"");
					break;
				// AME(st:key, st:arr_ref): pops arr_ref (top), then string key (below);
				// pushes node reference to map member arr[key] (or empty node if not found)
				case YaplOp::AME:
					fwrite($fhOut, "AME");
					break;
				// AMEW(st:key, st:arr_ref): like AME, promoting scalar var to node and creating member if not found
				case YaplOp::AMEW:
					fwrite($fhOut, "AMEW");
					break;
				// AAE(st:idx, st:arr_ref): pops arr_ref (top), then integer index (below);
				// pushes node reference to 0-based array element arr[idx] (returns scalar ref when idx == 0, else empty node if missing)
				case YaplOp::AAE:
					fwrite($fhOut, "AAE");
					break;
				// AAEW(st:idx, st:arr_ref): like AAE, promoting scalar var to node and allocating missing elements up to idx
				case YaplOp::AAEW:
					fwrite($fhOut, "AAEW");
					break;
				// LDK(st:node_ref): pops node reference (type 5) and pushes its string key (or "" if none/non-node)
				case YaplOp::LDK:
					fwrite($fhOut, "LDK");
					break;
				// BZ(op:addr): pop value and jump to absolute code offset addr if falsy (0, "", or "0")
				case YaplOp::BZ:
					fwrite($fhOut, "BZ #{$arg}");
					break;
				// J(op:addr): unconditional jump to absolute code offset addr
				case YaplOp::J:
					fwrite($fhOut, "J #{$arg}");
					break;
				// BNE(op:addr): pop two values and jump to absolute code offset addr if not equal
				case YaplOp::BNE:
					fwrite($fhOut, "BNE #{$arg}");
					break;
				// CALL(op:str_idx): call builtin ("mod:fn") or YAPL function ("mod.fn") named by stringPool[str_idx]
				case YaplOp::CALL:
					fwrite($fhOut, "CALL {$this->stringPool[$arg]}");
					break;
				// CALLD(st:name): pop string value from stack and call the named builtin/YAPL function
				case YaplOp::CALLD:
					fwrite($fhOut, "CALLD");
					break;
				// RET(st:val): pop return value, unwind stack frame back to MBP, and push return value onto caller stack
				case YaplOp::RET:
					fwrite($fhOut, "RET");
					break;
				// HALT(): stop VM at top-level frame, or finish template sub-frame (pushing captured output for tpl:read/cacheread)
				case YaplOp::HALT:
					fwrite($fhOut, "HALT");
					break;
				// MOD(st:a, st:b): perform integer a % b and push result
				case YaplOp::MOD:
					fwrite($fhOut, "MOD");
					break;
				// ADD(st:a, st:b): integer a + b if both parse as int; otherwise string concatenation a . b
				case YaplOp::ADD:
					fwrite($fhOut, "ADD");
					break;
				// SUB(st:a, st:b): integer a - b if both parse as int; otherwise removes first occurrence of substring b from a
				case YaplOp::SUB:
					fwrite($fhOut, "SUB");
					break;
				// MUL(st:a, st:b): perform integer a * b and push result
				case YaplOp::MUL:
					fwrite($fhOut, "MUL");
					break;
				// DIV(st:a, st:b): perform integer a / b and push result (returns 0 on divide-by-zero)
				case YaplOp::DIV:
					fwrite($fhOut, "DIV");
					break;
				// MBP(): push a base-pointer frame marker (type 1) onto the stack before pushing call arguments
				case YaplOp::MBP:
					fwrite($fhOut, "MBP");
					break;
				// INCL(op:local_idx): increment locals[idx] by 1 if numeric; otherwise append '1' to its string value
				case YaplOp::INCL:
					fwrite($fhOut, "INCL [{$arg}]");
					break;
				// POP(): discard top value from stack
				case YaplOp::POP:
					fwrite($fhOut, "POP");
					break;
				// LAND(st:a, st:b): logical AND (!isZero(a) && !isZero(b)), pushes 0 or 1
				case YaplOp::LAND:
					fwrite($fhOut, "LAND");
					break;
				// LOR(st:a, st:b): logical OR (!isZero(a) || !isZero(b)), pushes 0 or 1
				case YaplOp::LOR:
					fwrite($fhOut, "LOR");
					break;
				// LNOT(st:a): logical NOT (isZero(a)), pushes 0 or 1
				case YaplOp::LNOT:
					fwrite($fhOut, "LNOT");
					break;
				// BAND: unimplemented no-op in httpd VM (use math:and)
				case YaplOp::BAND:
					fwrite($fhOut, "BAND");
					break;
				// BOR: unimplemented no-op in httpd VM (use math:or)
				case YaplOp::BOR:
					fwrite($fhOut, "BOR");
					break;
				// BNOT: unimplemented no-op in httpd VM (use math:not)
				case YaplOp::BNOT:
					fwrite($fhOut, "BNOT");
					break;
				// STR_GET(): fast-path builtin call to 'str:get'
				case YaplOp::STRGET:
					fwrite($fhOut, "STR_GET // CALL str:get");
					break;
				// STR_PRI(): fast-path builtin call to 'str:print'
				case YaplOp::STRPRI:
					fwrite($fhOut, "STR_PRI // CALL str:print");
					break;
				// TPL_SRC(): fast-path call to 'tpl:source' (renders template to current output stream)
				case YaplOp::TPLSRC:
					fwrite($fhOut, "TPL_SRC // CALL tpl:source");
					break;
				// TPL_READ(): fast-path call to 'tpl:read' (renders template into memory buffer and returns string)
				case YaplOp::TPLREAD:
					fwrite($fhOut, "TPL_READ // CALL tpl:read");
					break;
				default:
					$opHex = dechex($op);
					throw new Exception("Unimplemented op 0x{$opHex} ({$op})");
			}

			fwrite($fhOut, "\n");
		}
	}

	private function disassembleYaplFile($fh = STDOUT){
		for($i=0; $i<$this->hdr->num_functions; $i++){
			$fn = $this->functions[$i]->name;
			fwrite($fh, "== disassembly for '{$fn}' ==\n");
			$this->disassemble($fn, $fh);
		}
	}

	private function disassembleTplFile($fh = STDOUT){
		// we're disassembling a TPL, so there's only 1 function
		fwrite($fh, "== TPL disassembly\n");
		fseek($this->fh, $this->code_offset);
		// read all code until EOF
		$code = stream_get_contents($this->fh);
		$this->dasmBuffer($code, 0, $fh);
	}

	public function disassembleAll($fh = STDOUT){
		switch($this->hdr->type){
			case YaplFileType::TPL:
				$this->disassembleTplFile($fh);
				break;
			case YaplFileType::YAPL:
				$this->disassembleYaplFile($fh);
				break;
			default:
				throw new InvalidArgumentException("Invalid or unsupported file type {$this->hdr->type}");
		}
	}

	public function disassemble(string $name, $fh = STDOUT){
		if(!$this->loaded){
			throw new LogicException("Call load first");
		}


		$code_start = -1;
		$code_end = -1;

		$idx = $this->funcNamesMap[$name] ?? null;
		if($idx === null){
			throw new InvalidArgumentException("Function {$name} not found");
		}

		$fn = $this->functions[$idx];
		$code_start = $fn->code_offset;
		if($idx + 1 < $this->hdr->num_functions){
			$code_end = $this->functions[$idx+1]->code_offset;
		} else {
			$code_end = $this->fileSize - $this->code_offset;
		}

		$code_length = $code_end - $code_start;
		if($code_length < 1){
			// empty function body
			return;
		}
		
		$code_va = $code_start;
		$code_pa = $code_start + $this->code_offset;

		fseek($this->fh, $code_pa);
		$code_buf = fread($this->fh, $code_length);
		$this->dasmBuffer($code_buf, $code_va, $fh);
		
	}

	public function __destruct(){
		if(is_resource($this->fh)){
			fclose($this->fh);
		}
	}
}