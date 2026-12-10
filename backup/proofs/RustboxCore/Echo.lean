namespace RustboxCore.Echo

def isEchoFlagByte (b : UInt8) : Bool :=
  b == 101 || b == 69 || b == 110

def isEchoFlagList : List UInt8 → Bool
  | [] => false
  | b :: rest =>
    if b == 45 then
      match rest with
      | [] => false
      | _ => rest.all isEchoFlagByte
    else false

def joinSpace : List (List UInt8) → List UInt8
  | [] => []
  | [x] => x
  | x :: rest => x ++ [32] ++ joinSpace rest

def renderEchoLiteral (args : List (List UInt8)) (displayReturn : Bool) : List UInt8 :=
  let body := joinSpace args
  if displayReturn then body ++ [10] else body

theorem isEchoFlagList_nil : isEchoFlagList [] = false := rfl

theorem isEchoFlagList_dash : isEchoFlagList [45] = false := rfl

theorem renderEchoLiteral_nil_nl : renderEchoLiteral [] true = [10] := rfl

theorem renderEchoLiteral_nil_no_nl : renderEchoLiteral [] false = [] := rfl

end RustboxCore.Echo
