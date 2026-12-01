// Mach-O ObjC fixture (no SDK): a root class, a subclass with a property, categories and sends through
// objc_msgSend. Built for x86-64 with -fobjc-runtime=macosx (objc2, linked by ld64.lld with dynamic lookups) and
// for i386 with -fobjc-runtime=macosx-fragile (objc1 __OBJC segment, object only): ivars stay explicit for it.
int puts(const char* s);

__attribute__((objc_root_class))
@interface Base {
    int _count;
}
+ (id)alloc;
- (id)init;
- (int)count;
@end

@interface Counter : Base {
    int _step;
}
@property int step;
- (void)bump:(int)by;
@end

@implementation Base
+ (id)alloc { return 0; }
- (id)init { return self; }
- (int)count { return _count; }
@end

@implementation Counter
@synthesize step = _step;
- (void)bump:(int)by { _count += by * self.step; }
@end

@interface Counter (Extra)
- (int)twice;
@end
@implementation Counter (Extra)
- (int)twice { return [self count] * 2; }
@end

@interface Counter (Logging)
- (void)log:(const char*)msg;
+ (int)version;
@end
@implementation Counter (Logging)
- (void)log:(const char*)msg { puts(msg); [self bump:1]; }
+ (int)version { return 3; }
@end

int start(void) {
    Counter* c = [[Counter alloc] init];
    [c bump:3];
    [c log:"bumped"];
    return [c twice] + [Counter version];
}
