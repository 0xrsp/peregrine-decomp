/* Synthetic Unity IL2CPP program shared by the native fixture (il2cpp_fx.c: method bodies, Il2CppType table, field
   offsets, CodeRegistration / MetadataRegistration per metadata version) and tests/test_il2cpp.cpp (which writes the
   matching global-metadata.dat per version). C and C++.

   Images:   0 mscorlib.dll        typedefs 0-6   (<Module>, System.Object, System.String, Int32, Single, Boolean, Void)
             1 Assembly-CSharp.dll typedefs 7-11  (<Module>, Game.Player, Game.Vec2 (struct), Game.Boss : Player,
                                                   Game.Player.Stats (nested))
   Methods:  0 Object..ctor  1 String.Concat (static)  2 Player..ctor  3 Player.TakeDamage  4 Player.get_Speed
             5 Player.Greet  6 Player.Create (static)  7 Player.OnDeath (no body)  8 Vec2.Length  9 Boss.Enrage
             10 Boss.TakeDamage  11 Stats.Reset */
#ifndef IL2CPP_MODEL_H
#define IL2CPP_MODEL_H

#define IL2FX_TYPEDEFS 12
#define IL2FX_METHODS 12

/* Il2CppType table (written out in il2cpp_fx.c): 0 void, 1 bool, 2 int, 3 float, 4 string, 5 object, 6 Game.Player,
   7 Game.Vec2, 8 Game.Boss, 9 <Module> (mscorlib), 10 <Module> (Assembly-CSharp), 11 int[], 12 int (private field),
   13 float (public field), 14 string (private field), 15 static int, 16 Vec2 (public field), 17 static Player,
   18 Game.Player.Stats, 19 int[] (public field). */
#define IL2FX_TYPE_COUNT 20

/* Metadata usages: X(kind, index). Kinds: 1 TypeInfo, 2 Il2CppType, 3 MethodDef, 4 FieldInfo, 5 StringLiteral. */
#define IL2FX_USAGES(X)                                                         \
    X(5, 0)             /* StringLiteral_0 "Hello, I am a player" */            \
    X(5, 1)             /* StringLiteral_1 "RAAAGH!" */                         \
    X(5, 2)             /* StringLiteral_2 "Player" */                          \
    X(1, 6)             /* Game.Player_TypeInfo */                              \
    X(3, 2)             /* Method$Game.Player..ctor() */                        \
    X(4, 0)             /* Field$Game.Player.hp (field ref 0) */                \
    X(2, 7)             /* Game.Vec2_var */

#define IL2FX_USAGE_COUNT 7

/* Field offsets for pointer size PS (object header = 2 * PS). Player: hp, speed, name, pos, s_count (static),
   s_instance (static), scores; Vec2: x, y (boxed offsets); Boss: rage; Stats: kills. */
#define IL2FX_PLAYER_SIZE(PS) (2 * (PS) + 8 + (PS) + 8 + (PS))
#endif
